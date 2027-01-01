"""
Security Advisory RSS Proxy Server — Python v2
================================================
All pending fixes applied — 2026 August 19
"""

import os, re, json, time, logging, threading, secrets
from collections import Counter
from datetime import datetime, timezone, timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor, as_completed

import feedparser, requests
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from flask_compress import Compress
from cachetools import TTLCache
from apscheduler.schedulers.background import BackgroundScheduler
from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail

# ─── LOGGING ──────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
log = logging.getLogger(__name__)

# ─── APP ──────────────────────────────────────────────────────────────────────
app = Flask(__name__)
Compress(app)   # gzip all responses — reduces bandwidth ~87%
CORS(app, origins=[
    "https://ssipankajsingh.github.io",
    "https://az-cnx-use-prd-mcp-socadv-ca1.greentree-51225e4d.eastus.azurecontainerapps.io",
    "http://localhost:3000","http://localhost:5500","http://127.0.0.1:5500",
])

# ─── ENV ──────────────────────────────────────────────────────────────────────
SENDGRID_API_KEY = os.getenv("SENDGRID_API_KEY","")
ACCESS_CODE      = os.getenv("ACCESS_CODE","")
VIEWER_ACCESS_CODE = os.getenv("VIEWER_ACCESS_CODE","")  # optional read-only team code — no write access
NVD_API_KEY      = os.getenv("NVD_API_KEY","")     # Free key: nvd.nist.gov/developers/request-an-api-key
ADMIN_PIN        = os.getenv("ADMIN_PIN","")   # Required for /admin/* routes — set on Render
TEAMS_WEBHOOK    = os.getenv("TEAMS_WEBHOOK","")
DIGEST_EMAIL     = os.getenv("DIGEST_EMAIL","")
PORT             = int(os.getenv("PORT",3001))
SUPABASE_URL     = os.getenv("SUPABASE_URL","").rstrip("/")
SUPABASE_KEY     = os.getenv("SUPABASE_KEY","")
FETCH_WINDOW_DAYS = 30   # Drop feed items older than this many days at ingest
CRON_SECRET       = os.getenv("CRON_SECRET", "")   # Secret token for /fetch-now endpoint
VULNCHECK_API_KEY = os.getenv("VULNCHECK_API_KEY","")  # VulnCheck Community API key (free at vulncheck.com/community)

# ─── CACHE ────────────────────────────────────────────────────────────────────
cache      = TTLCache(maxsize=200, ttl=3600)
cache_lock = threading.Lock()
_feed_failures:dict = {}  # consecutive failures per source
_feed_disabled:dict = {}  # {key: disabled_until_unix_ts}
# Per-feed history for /v1/feeds + MCP get_feed_health: when it last worked, since when
# it has been failing, why. In memory — resets on restart (reported as tracking_since).
_feed_health:dict = {}    # {key: {last_attempt_at, last_success_at, failing_since, consecutive_failures, last_error, insecure_tls}}

def _note_feed(key: str, ok: bool, err: str = "", insecure_tls: bool = False, count=None):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    h = _feed_health.setdefault(key, {"consecutive_failures": 0})
    h["last_attempt_at"] = now
    if ok:
        h.update(last_success_at=now, consecutive_failures=0, failing_since=None,
                 last_error=None, insecure_tls=insecure_tls, last_count=count)
    else:
        h["consecutive_failures"] = h.get("consecutive_failures", 0) + 1
        h["failing_since"] = h.get("failing_since") or now
        h["last_error"] = (err or "")[:160]

_SPECIAL_READER_FEEDS = {"cisa_kev", "ghsa", "cvelist_github", "vulncheck_nvd", "vulncheck_kev", "mozilla"}

def _feed_health_report() -> dict:
    """Shared by /v1/feeds and MCP get_feed_health."""
    detail = {}
    for k in TRUSTED_FEEDS:
        h = _feed_health.get(k, {})
        status = ("disabled" if _feed_disabled.get(k, 0) > time.time() else
                  "failing" if h.get("consecutive_failures") else
                  "ok (TLS certificate check skipped)" if h.get("insecure_tls") else
                  "ok (no recent items)" if h.get("last_success_at") and h.get("last_count") == 0 else
                  "ok" if h.get("last_success_at") else "not yet checked")
        detail[k] = {"status": status, **{f: h.get(f) for f in
                     ("last_success_at", "last_attempt_at", "failing_since", "consecutive_failures", "last_error", "last_count")}}
    return {
        "tracking_since": datetime.fromtimestamp(START_TIME, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "failing_detail": {k: v for k, v in detail.items() if v["status"] in ("failing", "disabled")},
        "insecure_tls":   [k for k, v in detail.items() if v["status"].startswith("ok (TLS")],
        "feeds":          detail,
    }

# ─── IN-MEMORY ADVISORY CACHE ─────────────────────────────────────────────────
# Caches full Supabase advisory read for 10 minutes in Flask process memory.
# Eliminates repeat Supabase reads when multiple users hit dashboard simultaneously.
# Cache is invalidated automatically when background refresh saves new data.
# At 12K rows × ~400B = ~4.8MB per load — saves ~80% of Supabase reads in practice.
_mem_advisory_cache: list = []          # cached advisory list
_mem_advisory_ts:    float = 0.0        # unix timestamp of last Supabase read
_mem_advisory_lock   = threading.Lock() # thread-safe cache access
MEM_CACHE_TTL        = 600              # 10 minutes — matches feed refresh interval

# Request coalescing — prevent parallel /advisories calls hammering Supabase
# When multiple clients request simultaneously, only ONE fetch runs;
# all others wait and share its result
_advisories_lock   = threading.Lock()   # serialises load + bg-refresh trigger
_advisories_event  = threading.Event()  # signals waiting threads when result ready
_advisories_result = None               # cached result shared across coalesced requests
_advisories_event.set()                 # starts "unlocked" (no fetch in progress)
FEED_DISABLE_AFTER  = 10
FEED_RETRY_AFTER_H  = 24

# ─── SUPABASE ─────────────────────────────────────────────────────────────────
def _pgq(value) -> str:
    """URL-encode a value for a PostgREST filter (eq.<value>) — stops & / = / ? injection."""
    return requests.utils.quote(str(value), safe="")

def _pg_in(values) -> str:
    """URL-encoded PostgREST in.() filter with each value double-quoted, so ids containing
    , ( ) & or quotes can't break or truncate the list."""
    quoted = ",".join('"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values)
    return _pgq(f"in.({quoted})")

def _pg_id_batches(ids, max_ids=100, max_chars=5000):
    """Yield id batches whose encoded in.() filter stays well under URL length limits."""
    batch, size = [], 0
    for i in ids:
        est = len(_pgq(i)) + 9            # quotes + comma, encoded
        if batch and (len(batch) >= max_ids or size + est > max_chars):
            yield batch; batch, size = [], 0
        batch.append(i); size += est
    if batch:
        yield batch

def supa_headers(prefer="return=representation"):
    return {"apikey":SUPABASE_KEY,"Authorization":f"Bearer {SUPABASE_KEY}",
            "Content-Type":"application/json","Prefer":prefer}

def supa_record_feed_metrics(source_id:str, item_count:int, items:list,
                              success:bool, error_msg:str="", duration_ms:int=0):
    """Record per-source fetch metrics for Feed Health Monitor history."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        cve_rate  = round(sum(1 for i in items if i.get("cve","").startswith("CVE-")) / max(item_count,1) * 100, 1)
        cvss_rate = round(sum(1 for i in items if i.get("cvss")) / max(item_count,1) * 100, 1)
        payload = {"source_id":source_id,"item_count":item_count,"cve_rate":cve_rate,
                   "cvss_rate":cvss_rate,"success":success,
                   "error_msg":error_msg[:200] if error_msg else None,"duration_ms":duration_ms}
        requests.post(f"{SUPABASE_URL}/rest/v1/feed_metrics",
                     headers={**supa_headers(),"Prefer":"return=minimal"},
                     json=payload, timeout=5)
    except Exception as e:
        log.debug(f"[feed_metrics] {e}")

def _supa_get_all(table: str, select: str = "*", order: str = "id.asc", page: int = 1000, timeout: int = 15) -> list:
    """Read every row of a table. Supabase caps each response at 1000 rows (max-rows),
    so a single GET silently truncates — page with limit/offset on a stable order."""
    rows, offset = [], 0
    while True:
        r = requests.get(f"{SUPABASE_URL}/rest/v1/{table}?select={select}&order={order}&limit={page}&offset={offset}",
                         headers=supa_headers(), timeout=timeout)
        if r.status_code not in (200, 206):
            log.warning(f"[SUPABASE] {table} page offset={offset}: HTTP {r.status_code} — returning {len(rows)} rows")
            break
        batch = r.json()
        rows.extend(batch)
        if len(batch) < page:
            break
        offset += len(batch)
    return rows

def supa_get_acks() -> dict:
    if not (SUPABASE_URL and SUPABASE_KEY): return {}
    try:
        rows = _supa_get_all("acknowledgments")
        if rows:
            return {row["id"]:{
                "by":          row["acknowledged_by"],
                "at":          row["acknowledged_at"],
                "note":        row.get("note",""),
                "status":      row.get("status","In Review"),
                "assigned_to": row.get("assigned_to",""),
                "ai_triage":   row.get("ai_triage",""),
            } for row in rows}
    except Exception as e: log.error(f"[SUPABASE] get_acks: {e}")
    return {}

def _record_history(advisory_id:str, cve_id:str, severity:str, from_status:str,
                    to_status:str, changed_by:str, note:str, assigned_to:str):
    """Write audit trail row to advisory_history."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        requests.post(f"{SUPABASE_URL}/rest/v1/advisory_history",
            headers={**supa_headers(),"Prefer":"return=minimal"},
            json={"advisory_id":advisory_id,"cve_id":cve_id or None,
                  "severity":severity or None,"from_status":from_status or None,
                  "to_status":to_status,"changed_by":changed_by,
                  "note":note or None,"assigned_to":assigned_to or None},
            timeout=5)
    except Exception as e: log.debug(f"[advisory_history] {e}")

def _record_sla_breach(advisory_id:str, cve_id:str, severity:str, source:str,
                        published_at:str, overdue_hours:int, assigned_to:str=""):
    """Record SLA breach to permanent sla_audit_log table."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        sla_h = {"Critical":24,"High":72,"Medium":168}.get(severity,168)
        requests.post(f"{SUPABASE_URL}/rest/v1/sla_audit_log",
            headers={**supa_headers(),"Prefer":"return=minimal"},
            json={"advisory_id":advisory_id,"cve_id":cve_id or None,
                  "severity":severity or None,"source":source or None,
                  "published_at":published_at or None,"sla_hours":sla_h,
                  "breached_at":datetime.now(timezone.utc).isoformat(),
                  "overdue_hours":overdue_hours,"assigned_to":assigned_to or None},
            timeout=5)
    except Exception as e: log.debug(f"[sla_audit_log] {e}")

def supa_save_saved_search(name:str, owner:str, filters:dict, is_shared:bool=False) -> bool:
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        r = requests.post(f"{SUPABASE_URL}/rest/v1/saved_searches",
            headers={**supa_headers(),"Prefer":"return=minimal"},
            json={"name":name,"owner":owner,"filters":filters,"is_shared":is_shared}, timeout=5)
        return r.status_code in (200,201)
    except Exception as e: log.debug(f"[saved_searches] {e}"); return False

def supa_load_saved_searches(owner:str="") -> list:
    if not (SUPABASE_URL and SUPABASE_KEY): return []
    try:
        r = requests.get(f"{SUPABASE_URL}/rest/v1/saved_searches?select=*&order=used_at.desc&limit=50",
                        headers=supa_headers(), timeout=8)
        if r.status_code == 200:
            return [row for row in r.json() if row.get("owner")==owner or row.get("is_shared")]
    except Exception as e: log.debug(f"[saved_searches] {e}")
    return []

def supa_delete_saved_search(search_id:int) -> bool:
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        r = requests.delete(f"{SUPABASE_URL}/rest/v1/saved_searches?id=eq.{search_id}",
                           headers=supa_headers(), timeout=5)
        return r.status_code in (200,204)
    except Exception as e: log.debug(f"[saved_searches] {e}"); return False

def supa_search_archive(limit:int=200, offset:int=0, severity:str="", source:str="",
                        days_back:int=365, q:str=""):
    """Server-side archive search with paging and an exact total.
    Returns (items, total) or None when Supabase rejects the query (caller falls back to the
    older two-query loader). Same archive definition as supa_load_archived: rows flagged
    archived, or not yet flagged but first fetched more than ARCHIVE_AFTER_DAYS ago."""
    if not (SUPABASE_URL and SUPABASE_KEY): return None
    try:
        now_dt     = datetime.now(timezone.utc)
        cutoff_old = (now_dt - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cutoff_arc = (now_dt - timedelta(days=ARCHIVE_AFTER_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        archived = f"or(is_archived.eq.true,fetched_at.lte.{cutoff_arc})"
        conds = [archived]
        q = re.sub(r"[^\w .:/\-]", " ", q or "")[:60].strip()     # keep PostgREST syntax characters out
        if len(q) >= 2:
            fields = ("id", "data->>title", "data->>cve", "data->>vendor", "data->>summary")
            conds.append("or(" + ",".join(f"{f}.ilike.*{q}*" for f in fields) + ")")
        params = {"select": "data", "fetched_at": f"gte.{cutoff_old}", "and": "(" + ",".join(conds) + ")",
                  "order": "fetched_at.desc", "limit": limit, "offset": max(0, offset)}
        if severity: params["severity"] = f"eq.{severity}"
        if source:   params["source"] = f"eq.{source}"
        hdr = {**supa_headers(), "Prefer": "count=exact"}
        r = requests.get(f"{SUPABASE_URL}/rest/v1/advisory_cache", params=params, headers=hdr, timeout=20)
        if r.status_code not in (200, 206):
            log.warning(f"[ARCHIVE] search query rejected: HTTP {r.status_code} {r.text[:120]}")
            return None
        items = [row["data"] for row in r.json() if row.get("data") and row["data"].get("id")]
        total = len(items)
        m = re.search(r"/(\d+)$", r.headers.get("Content-Range", ""))
        if m: total = int(m.group(1))
        return items, total
    except Exception as e:
        log.warning(f"[ARCHIVE] search failed: {e}")
        return None

def supa_load_archived(limit:int=200, offset:int=0, severity:str="",
                        source:str="", days_back:int=365) -> list:
    """
    Load archived advisories — dual query strategy:
    Query A: rows flagged is_archived=true within retention window (fetched_at)
    Query B: rows not yet archived but old enough (fetched_at older than ARCHIVE_AFTER_DAYS)
    Using fetched_at not published — CVE published dates are historical and would
    wrongly exclude recently-ingested old CVEs. is_news column removed (doesn't exist).
    """
    if not (SUPABASE_URL and SUPABASE_KEY): return []
    try:
        now_dt     = datetime.now(timezone.utc)
        cutoff_old = (now_dt - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cutoff_arc = (now_dt - timedelta(days=ARCHIVE_AFTER_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        results    = {}

        # Query A: explicitly archived rows within retention window
        url_a = (f"{SUPABASE_URL}/rest/v1/advisory_cache"
                 f"?select=data&is_archived=eq.true&fetched_at=gte.{cutoff_old}"
                 f"&order=fetched_at.desc&limit={limit}")
        if severity: url_a += f"&severity=eq.{severity}"
        if source:   url_a += f"&source=eq.{source}"
        r_a = requests.get(url_a, headers=supa_headers(), timeout=15)
        if r_a.status_code == 200:
            for row in r_a.json():
                d = row.get("data")
                if d and d.get("id"): results[d["id"]] = d

        # Query B: old unarchived rows (fallback before nightly job runs)
        url_b = (f"{SUPABASE_URL}/rest/v1/advisory_cache"
                 f"?select=data&is_archived=eq.false"
                 f"&fetched_at=gte.{cutoff_old}&fetched_at=lte.{cutoff_arc}"
                 f"&order=fetched_at.desc&limit={limit}")
        if severity: url_b += f"&severity=eq.{severity}"
        if source:   url_b += f"&source=eq.{source}"
        r_b = requests.get(url_b, headers=supa_headers(), timeout=15)
        if r_b.status_code == 200:
            for row in r_b.json():
                d = row.get("data")
                if d and d.get("id") and d["id"] not in results:
                    results[d["id"]] = d

        items = list(results.values())
        log.info(f"[ARCHIVE] Loaded {len(items)} items (A:{r_a.status_code} B:{r_b.status_code})")
        return items
    except Exception as e:
        log.error(f"[ARCHIVE] {e}")
        return []

def supa_get_sla_audit(days:int=365) -> list:
    if not (SUPABASE_URL and SUPABASE_KEY): return []
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/sla_audit_log?order=breached_at.desc&limit=500&breached_at=gte.{cutoff}",
            headers=supa_headers(), timeout=10)
        return r.json() if r.status_code == 200 else []
    except Exception as e: log.debug(f"[sla_audit] {e}"); return []

def _check_kev_due_alerts():
    """Teams + email alert for KEV items due within 3 days (nightly)."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        r=requests.get(f"{SUPABASE_URL}/rest/v1/advisory_cache?is_kev=eq.true&is_archived=eq.false&select=data",
                      headers=supa_headers(),timeout=10)
        if r.status_code!=200: return
        items=[row["data"] for row in r.json() if row.get("data")]
        patched={a["id"] for a in _supa_get_all("acknowledgments","id,status") if a.get("status") in ("Patched","Accepted Risk","False Positive")}
        now_dt=datetime.now(timezone.utc); alerts=[]
        for item in items:
            due=item.get("kev_due_date","")
            if not due or item.get("id") in patched: continue
            try:
                dd=datetime.fromisoformat(due.replace("Z","+00:00"))
                if dd.tzinfo is None: dd=dd.replace(tzinfo=timezone.utc)
                d_left=(dd-now_dt).days
                if 0<=d_left<=3: alerts.append({"cve":item.get("cve",""),"title":(item.get("title",""))[:80],"days":d_left,"due":due[:10]})
            except Exception: continue
        if not alerts: return
        log.info(f"[KEV-ALERT] {len(alerts)} KEV items due within 3 days")
        if TEAMS_WEBHOOK:
            rows="\n".join(f"- **{a['cve']}** due in {a['days']}d ({a['due']}) — {a['title']}" for a in alerts)
            requests.post(TEAMS_WEBHOOK,json={"text":f"KEV Remediation Due — {len(alerts)} unpatched item(s) approaching CISA deadline:\n{rows}"},timeout=8)
        if SENDGRID_API_KEY and DIGEST_EMAIL:
            from sendgrid.helpers.mail import Mail as _M; import sendgrid as _sg
            rows_h="".join(f"<tr><td style='padding:6px;border-bottom:1px solid #f0f0f0;font-weight:600'>{a['cve']}</td><td style='padding:6px;border-bottom:1px solid #f0f0f0;color:#dc2626;font-weight:700'>{'TODAY' if a['days']==0 else str(a['days'])+'d'}</td><td style='padding:6px;border-bottom:1px solid #f0f0f0'>{a['due']}</td><td style='padding:6px;border-bottom:1px solid #f0f0f0;font-size:11px'>{a['title']}</td></tr>" for a in alerts)
            html=f"""<div style='font-family:Arial,sans-serif;max-width:620px'><div style='background:#dc2626;color:#fff;padding:16px 20px;border-radius:8px 8px 0 0'><h2 style='margin:0'>KEV Remediation Due Soon</h2><p style='margin:4px 0 0;opacity:0.8'>{len(alerts)} item(s) due within 3 days</p></div><table width='100%' style='border-collapse:collapse'><thead><tr style='background:#f8f8f8'><th style='padding:7px;text-align:left;font-size:11px;color:#888'>CVE</th><th style='padding:7px;text-align:left;font-size:11px;color:#888'>Due In</th><th style='padding:7px;text-align:left;font-size:11px;color:#888'>Due Date</th><th style='padding:7px;text-align:left;font-size:11px;color:#888'>Advisory</th></tr></thead><tbody>{rows_h}</tbody></table><div style='padding:14px;text-align:center;background:#f8f8f8;border-radius:0 0 8px 8px'><a href='https://ssipankajsingh.github.io/security-advisory-dashboard/' style='background:#dc2626;color:#fff;padding:10px 24px;border-radius:6px;text-decoration:none;font-weight:600'>View Dashboard</a></div></div>"""
            _sg.SendGridAPIClient(SENDGRID_API_KEY).send(_M(from_email=SENDER_EMAIL or "soc@concentrix.com",to_emails=DIGEST_EMAIL,
                subject=f"[{len(alerts)} KEV] CISA remediation due within 3 days",html_content=html))
    except Exception as e: log.error(f"[KEV-ALERT] {e}")


def supa_save_archived():
    """
    Nightly archive + purge (01:00 UTC).
    KEY FIX: all date filters use fetched_at (when WE ingested), NOT published
    (CVE published dates are historical — filtering on published wrongly kept/deleted rows)
    Steps: count before → archive old rows → hard-delete expired → safety valve → log delta
    """
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        now_dt   = datetime.now(timezone.utc)
        now_iso  = now_dt.isoformat()
        arch_cut = (now_dt - timedelta(days=ARCHIVE_AFTER_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        hard_cut = (now_dt - timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        kev_cut  = (now_dt - timedelta(days=730)).strftime("%Y-%m-%dT%H:%M:%SZ")
        met_cut  = (now_dt - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Count active rows before
        before_r = requests.get(
            f"{SUPABASE_URL}/rest/v1/advisory_cache?select=id&is_archived=eq.false",
            headers={**supa_headers(),"Prefer":"count=exact","Range-Unit":"items","Range":"0-0"},
            timeout=10)
        before_count = int(before_r.headers.get("Content-Range","0/0").split("/")[-1] or 0)
        log.info(f"[NIGHTLY] Active rows before purge: {before_count}")

        # Archive non-KEV rows older than ARCHIVE_AFTER_DAYS (by fetched_at)
        arch_r = requests.patch(
            f"{SUPABASE_URL}/rest/v1/advisory_cache"
            f"?is_archived=eq.false&is_kev=eq.false&is_zero_day=eq.false&fetched_at=lt.{arch_cut}",
            headers={**supa_headers(),"Prefer":"return=minimal"},
            json={"is_archived":True,"archived_at":now_iso}, timeout=20)
        log.info(f"[NIGHTLY] Archive PATCH (non-KEV >{ARCHIVE_AFTER_DAYS}d): HTTP {arch_r.status_code}")

        # Hard-delete non-KEV rows older than 365d (by fetched_at)
        requests.delete(
            f"{SUPABASE_URL}/rest/v1/advisory_cache"
            f"?is_kev=eq.false&is_zero_day=eq.false&fetched_at=lt.{hard_cut}",
            headers=supa_headers(), timeout=15)

        # Hard-delete KEV rows older than 730d (by fetched_at)
        requests.delete(
            f"{SUPABASE_URL}/rest/v1/advisory_cache?is_kev=eq.true&fetched_at=lt.{kev_cut}",
            headers=supa_headers(), timeout=15)

        # Safety valve: if still > ACTIVE_ROW_HARD_CAP, force-archive oldest non-KEV
        after_r = requests.get(
            f"{SUPABASE_URL}/rest/v1/advisory_cache?select=id&is_archived=eq.false",
            headers={**supa_headers(),"Prefer":"count=exact","Range-Unit":"items","Range":"0-0"},
            timeout=10)
        after_count = int(after_r.headers.get("Content-Range","0/0").split("/")[-1] or 0)
        if after_count > ACTIVE_ROW_HARD_CAP:
            overflow = after_count - ACTIVE_ROW_HARD_CAP
            log.warning(f"[NIGHTLY] Safety valve: {after_count} rows > cap {ACTIVE_ROW_HARD_CAP} — archiving oldest {overflow}")
            oldest_r = requests.get(
                f"{SUPABASE_URL}/rest/v1/advisory_cache"
                f"?select=id&is_archived=eq.false&is_kev=eq.false&order=fetched_at.asc&limit={overflow}",
                headers=supa_headers(), timeout=15)
            if oldest_r.status_code == 200:
                ids = [r["id"] for r in oldest_r.json() if r.get("id")]
                for i in range(0, len(ids), 200):
                    batch = ids[i:i+200]
                    requests.patch(
                        f"{SUPABASE_URL}/rest/v1/advisory_cache?id={_pg_in(batch)}",
                        headers={**supa_headers(),"Prefer":"return=minimal"},
                        json={"is_archived":True,"archived_at":now_iso}, timeout=20)
                log.info(f"[NIGHTLY] Safety valve archived {len(ids)} rows")

        # Purge auxiliary tables
        requests.delete(f"{SUPABASE_URL}/rest/v1/advisory_history?changed_at=lt.{hard_cut}",
                        headers=supa_headers(), timeout=10)
        requests.delete(f"{SUPABASE_URL}/rest/v1/feed_metrics?fetched_at=lt.{met_cut}",
                        headers=supa_headers(), timeout=10)

        # Log before/after delta
        final_r = requests.get(
            f"{SUPABASE_URL}/rest/v1/advisory_cache?select=id&is_archived=eq.false",
            headers={**supa_headers(),"Prefer":"count=exact","Range-Unit":"items","Range":"0-0"},
            timeout=10)
        final_count = int(final_r.headers.get("Content-Range","0/0").split("/")[-1] or 0)
        log.info(f"[NIGHTLY] Complete: {before_count} → {final_count} active rows (removed {before_count-final_count})")
        _check_kev_due_alerts()
    except Exception as e:
        log.error(f"[NIGHTLY] Archive failed: {e}")

def supa_set_ack(advisory_id:str, by:str, note:str="", status:str="In Review",
                 assigned_to:str="", ai_triage:str="", prev_status:str="",
                 cve_id:str="", severity:str="") -> bool:
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        h = {**supa_headers(),"Prefer":"resolution=merge-duplicates,return=representation"}
        payload = {"id":advisory_id,"acknowledged_by":by,
                   "acknowledged_at":datetime.now(timezone.utc).isoformat(),
                   "note":note,"status":status,"assigned_to":assigned_to,"ai_triage":ai_triage}
        r = requests.post(f"{SUPABASE_URL}/rest/v1/acknowledgments", headers=h, json=payload, timeout=8)
        ok = r.status_code in (200,201)
        if ok and status:
            threading.Thread(target=_record_history,
                args=(advisory_id,cve_id,severity,prev_status,status,by,note,assigned_to),
                daemon=True).start()
        return ok
    except Exception as e: log.error(f"[SUPABASE] set_ack: {e}"); return False

def supa_delete_ack(advisory_id:str, by:str) -> bool:
    """Only allow delete if acknowledged_by matches requester."""
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        # Verify ownership first
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/acknowledgments?id=eq.{requests.utils.quote(advisory_id)}&select=acknowledged_by",
            headers=supa_headers(), timeout=8)
        if r.status_code == 200:
            rows = r.json()
            if rows and rows[0].get("acknowledged_by","") != by:
                log.warning(f"[SUPABASE] Undo blocked: {advisory_id} owned by {rows[0].get('acknowledged_by')} not {by}")
                return False
        r = requests.delete(
            f"{SUPABASE_URL}/rest/v1/acknowledgments?id=eq.{requests.utils.quote(advisory_id)}",
            headers=supa_headers(), timeout=8)
        return r.status_code in (200,204)
    except Exception as e: log.error(f"[SUPABASE] delete_ack: {e}"); return False

# Retention windows — free tier has 488MB spare, ~400B/row after compression
# Safe to extend: 90d default uses only ~0.9MB, 180d KEV uses ~1.8MB
CACHE_RETENTION_DAYS = {
    "kev":      730,  # KEV — 2 years (historically significant, exploitation ongoing)
    "zeroday":  365,  # Zero-day — 1 year
    "critical": 365,  # Critical — 1 year
    "high":     180,  # High — 6 months
    "default":   90,  # Medium/Low/Unknown — 90 days (was 365, caused table bloat)
}
ARCHIVE_AFTER_DAYS  = 30    # Archive non-KEV/non-ZeroDay rows after 30 days
                            # (bumped from 14 as genuine fetched_at history now builds;
                            #  revisit at 60 in Nov 2026 once 2-month history accumulates)
ACTIVE_ROW_HARD_CAP = 12000  # Safety valve — ~400 advisories/day × 30d = ~12K active

# Fields stripped from /advisories response to reduce outbound bandwidth
# Frontend does NOT use these — stripping cuts payload ~40% before gzip
RESPONSE_STRIP_FIELDS = {
    "description",       # duplicates summary, often very long
    "exploit_refs",      # large nested list rarely displayed
    "epss_date",         # not shown in UI
    "kev_notes",         # internal KEV metadata, not displayed
    "author",            # not displayed
    "data_quality",      # internal scoring field
    "raw_summary",       # raw pre-normalised text
    "_nvd_queried",      # internal flag
    "nvd_enriched",      # internal flag
    "severity_corrected_by_nvd",  # internal flag
}

def _clamp_int(v, default: int, lo: int, hi: int) -> int:
    """Query/tool parameter -> int within [lo, hi]; junk falls back to the default."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(n, hi))

def slim_advisory(a: dict) -> dict:
    """Strip server-internal fields before sending to frontend. Reduces payload ~40%."""
    out = {k: v for k, v in a.items() if k not in RESPONSE_STRIP_FIELDS}
    # Truncate long text fields
    if out.get("summary") and len(out["summary"]) > 400:
        out["summary"] = out["summary"][:400] + "…"
    return out

def supa_save_advisory_cache(advisories:list) -> bool:
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        now = datetime.now(timezone.utc).isoformat()
        # IMP2: strip large/derived fields before saving — cuts row 1.1KB→400B
        # "tags" is kept (capped below): it carries KEV / ransomware / exploit-available /
        # exploitation signals that were previously lost on every save.
        STRIP_FIELDS = {"description","isNew","data_quality","exploit_refs",
                        "epss_date","author","kev_notes"}
        rows = []
        for a in advisories[:15000]:
            aid = a.get("id")
            if not aid: continue
            original_fetched = a.get("fetched_at") or now
            is_kev_item = bool(a.get("source","") in ("CISA KEV","cisa_kev","vulncheck_kev")
                               or "KEV" in (a.get("tags") or []))
            compressed = {k: v for k, v in a.items() if k not in STRIP_FIELDS}
            if compressed.get("summary"): compressed["summary"] = compressed["summary"][:300]
            if compressed.get("title"):   compressed["title"]   = compressed["title"][:200]
            if compressed.get("tags"):    compressed["tags"]    = [str(t)[:30] for t in compressed["tags"][:6]]
            rows.append({
                "id":          aid[:500],
                "data":        {**compressed, "isNew": False},
                "fetched_at":  original_fetched,
                "published":   (a.get("published") or now)[:50],
                "published_at":(a.get("published") or now)[:50],
                "severity":    (a.get("severity") or "Unknown")[:20],
                "source":      (a.get("source") or "")[:50],
                "cve_id":      (a.get("cve") or "")[:50],
                "cvss":        a.get("cvss"),
                "epss":        a.get("epss"),
                "is_kev":      is_kev_item,
                "is_zero_day": bool(a.get("zeroDay",False)),
            })
        # Pre-fetch existing fetched_at + NVD-corrected severities before upsert
        # fetched_at = "first seen" timestamp — must NEVER be overwritten on update
        # merge-duplicates overwrites ALL columns, so we restore fetched_at from DB
        h = {**supa_headers(), "Prefer": "resolution=merge-duplicates"}
        row_ids = [r["id"] for r in rows]
        existing_map = {}  # id → {fetched_at, severity, cvss, severity_corrected}
        # Look up existing rows in small, size-capped batches. Previous version used
        # 200-id batches in one try: a too-long URL (ids can be 500-char URLs) or one
        # timeout silently skipped batches, and every skipped row got fetched_at=now.
        failed_ids = set()
        for batch in _pg_id_batches(row_ids):
            ok = False
            for attempt in (1, 2):
                try:
                    cr = requests.get(
                        f"{SUPABASE_URL}/rest/v1/advisory_cache"
                        f"?select=id,fetched_at,severity,cvss,data&id={_pg_in(batch)}",
                        headers=supa_headers(), timeout=30)
                    if cr.status_code == 200:
                        for ex in cr.json():
                            # Only store if fetched_at exists (genuinely pre-existing row)
                            if ex.get("fetched_at"):
                                existing_map[ex["id"]] = {
                                    "fetched_at":         ex.get("fetched_at"),
                                    "severity":           ex.get("severity"),
                                    "cvss":               ex.get("cvss"),
                                    "severity_corrected": bool((ex.get("data") or {}).get("severity_corrected_by_nvd")),
                                }
                        ok = True
                        break
                    log.warning(f"[SUPABASE] Pre-fetch batch HTTP {cr.status_code} (attempt {attempt}): {cr.text[:120]}")
                except Exception as e:
                    log.warning(f"[SUPABASE] Pre-fetch batch error (attempt {attempt}): {e}")
            if not ok:
                failed_ids.update(batch)
        if failed_ids:
            # Can't confirm these rows' first-seen date — skip them this cycle rather than
            # overwrite fetched_at. They are picked up on the next refresh.
            rows = [r for r in rows if r["id"] not in failed_ids]
            log.warning(f"[SUPABASE] Skipping {len(failed_ids)} rows whose existing fetched_at could not be read")
        log.info(f"[SUPABASE] Pre-fetch: {len(existing_map)} existing, {len(rows)-len([r for r in rows if r['id'] in existing_map])} new, {len(failed_ids)} skipped")

        # Restore preserved values into upsert rows
        for row in rows:
            ex = existing_map.get(row["id"])
            if ex:
                # Preserve original first-seen — never overwrite with today's date
                if ex.get("fetched_at"):
                    row["fetched_at"] = ex["fetched_at"]
                    if row.get("data"): row["data"]["fetched_at"] = ex["fetched_at"]
                # Preserve NVD-corrected severity
                if ex.get("severity_corrected"):
                    row["severity"] = ex["severity"]
                    row["cvss"]     = ex["cvss"]
                    if row.get("data"):
                        row["data"]["severity"]                  = ex["severity"]
                        row["data"]["severity_corrected_by_nvd"] = True
                        row["data"]["_nvd_queried"]              = True
        # KEV / zero-day rows are exempt from archiving, but the nightly job only checks
        # that when it runs: a CVE archived as an ordinary advisory and LATER added to KEV
        # stayed hidden (65 of 565 KEVs were). Un-archive them whenever they're saved.
        for row in rows:
            if row["is_kev"] or row["is_zero_day"]:
                row["is_archived"] = False
        # PostgREST bulk upsert needs identical keys per request — batch per key set.
        groups = {}
        for row in rows:
            groups.setdefault(tuple(sorted(row)), []).append(row)
        saved = 0; failed = 0
        for grp in groups.values():
            for i in range(0, len(grp), 100):
                chunk = grp[i:i+100]
                r = requests.post(f"{SUPABASE_URL}/rest/v1/advisory_cache",
                                headers=h, json=chunk, timeout=20)
                if r.status_code not in (200,201):
                    log.warning(f"[SUPABASE] Cache batch failed: {r.status_code} — {r.text[:100]}")
                    failed += len(chunk)
                else:
                    saved += len(chunk)

        # R2/R4 fix: retention based on advisory type.
        # KEV + ZeroDay items kept longer — they remain exploitable past 30 days.
        # Filter on fetched_at, NOT published — published is the CVE's original
        # disclosure date (e.g. Log4Shell = 2021) and never changes, so filtering
        # on it would hard-delete long-standing KEV/ZeroDay entries on every save.
        now_dt = datetime.now(timezone.utc)
        for retention_type, days in [
            ("KEV",      CACHE_RETENTION_DAYS["kev"]),
            ("ZeroDay",  CACHE_RETENTION_DAYS["zeroday"]),
        ]:
            cutoff = (now_dt - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            if retention_type == "KEV":
                requests.delete(
                    f"{SUPABASE_URL}/rest/v1/advisory_cache?is_kev=eq.true&fetched_at=lt.{cutoff}",
                    headers=supa_headers(), timeout=10)
            else:
                requests.delete(
                    f"{SUPABASE_URL}/rest/v1/advisory_cache?is_zero_day=eq.true&is_kev=eq.false&fetched_at=lt.{cutoff}",
                    headers=supa_headers(), timeout=10)

        # Archive non-KEV rows older than ARCHIVE_AFTER_DAYS (use fetched_at, not published)
        archive_cutoff = (now_dt - timedelta(days=ARCHIVE_AFTER_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        requests.patch(
            f"{SUPABASE_URL}/rest/v1/advisory_cache"
            f"?is_archived=eq.false&is_kev=eq.false&is_zero_day=eq.false&fetched_at=lt.{archive_cutoff}",
            headers={**supa_headers(),"Prefer":"return=minimal"},
            json={"is_archived":True,"archived_at":now}, timeout=10)
        # Hard-delete rows older than 365d (use fetched_at, not published)
        hard_cutoff = (now_dt - timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        requests.delete(
            f"{SUPABASE_URL}/rest/v1/advisory_cache"
            f"?is_kev=eq.false&is_zero_day=eq.false&fetched_at=lt.{hard_cutoff}",
            headers=supa_headers(), timeout=10)

        status = f"{saved}/{len(rows)} saved"
        if failed: status += f", {failed} failed"
        log.info(f"[SUPABASE] Cache saved: {status}")
        # R6 fix: warn if significant failures
        if failed > len(rows) * 0.1:
            log.error(f"[SUPABASE] ⚠️  >10% of cache save failed ({failed}/{len(rows)}) — data may be incomplete")
        return failed == 0
    except Exception as e:
        log.error(f"[SUPABASE] save_cache: {e}")
        return False

def supa_load_advisory_cache(bypass_mem_cache: bool = False) -> list:
    """Load all rows from advisory_cache with 10-min in-memory TTL cache."""
    global _mem_advisory_cache, _mem_advisory_ts
    now = time.time()
    # ── Cache hit: zero Supabase calls ────────────────────────────────────────
    if not bypass_mem_cache:
        with _mem_advisory_lock:
            if _mem_advisory_cache and (now - _mem_advisory_ts) < MEM_CACHE_TTL:
                log.debug(f"[MEM-CACHE] Hit: {len(_mem_advisory_cache)} items (age {int(now-_mem_advisory_ts)}s)")
                return list(_mem_advisory_cache)
    # ── Cache miss: read from Supabase ────────────────────────────────────────
    log.info("[MEM-CACHE] Miss — reading from Supabase")
    if not (SUPABASE_URL and SUPABASE_KEY): return []
    all_items = []
    offset = 0
    chunk = 500   # smaller pages = less timeout risk on Supabase free tier
    while True:
        try:
            url = (f"{SUPABASE_URL}/rest/v1/advisory_cache"
                   f"?select=data&is_archived=eq.false"
                   f"&order=fetched_at.desc&limit={chunk}&offset={offset}")
            r = requests.get(url, headers=supa_headers(), timeout=20)
            if r.status_code in (500, 429):
                # HTTP 500/429 = Supabase rate-limited — stop pagination immediately
                # Return what we already have rather than empty — partial data beats nothing
                log.warning(f"[SUPABASE] load_cache page offset={offset}: HTTP {r.status_code} — returning {len(all_items)} items fetched so far")
                break
            if r.status_code != 200:
                log.warning(f"[SUPABASE] load_cache page offset={offset}: HTTP {r.status_code}")
                break
            rows = r.json()
            items = [row["data"] for row in rows if row.get("data")]
            all_items.extend(items)
            if len(rows) < chunk:
                break  # last page
            offset += chunk
        except Exception as e:
            log.error(f"[SUPABASE] load_cache page offset={offset}: {e}")
            break
    log.info(f"[SUPABASE] Cache loaded: {len(all_items)} items (paginated, {offset+chunk} rows scanned)")
    # R7 fix: deduplicate on load — same CVE may exist from multiple sources
    seen_ids = set(); deduped = []
    for item in all_items:
        iid = item.get("id","")
        if iid and iid not in seen_ids:
            seen_ids.add(iid); deduped.append(item)
    if len(deduped) < len(all_items):
        log.info(f"[SUPABASE] Deduped on load: {len(all_items)} → {len(deduped)} items")
    # Re-tag CNX matches on every load (~1s for 8K rows) so rule changes apply to stored
    # rows that no longer appear in any feed, not just to freshly fetched ones.
    # Hide CVEs the CNA has withdrawn ("Rejected reason: … issued in error")
    deduped = [i for i in deduped if not str(i.get("summary") or i.get("title_raw") or i.get("title") or "").startswith("Rejected reason")]
    for item in deduped:
        reconcile_advisory(item)
        cnx = match_cnx_stack(item)
        item["cnxStack"]       = cnx.get("matched", False)
        item["cnxTier"]        = cnx.get("tier", "")
        item["cnxEol"]         = cnx.get("eol", False)
        item["cnxEolProducts"] = cnx.get("eol_products", [])
        item["cnxVendors"]     = cnx.get("vendors", [])
    # ── Populate in-memory cache ───────────────────────────────────────────────
    if deduped:
        with _mem_advisory_lock:
            _mem_advisory_cache = deduped
            _mem_advisory_ts    = time.time()
        log.info(f"[MEM-CACHE] Populated: {len(deduped)} items, TTL {MEM_CACHE_TTL}s")
    return deduped

# In-memory source config cache — avoid Supabase call every feed fetch
_source_config_cache: dict = {}
_source_config_ts: float   = 0.0
SOURCE_CONFIG_TTL           = 300  # 5 minutes

def supa_get_source_config() -> dict:
    """Return {source_id: enabled} dict. Cached 5 min to avoid per-fetch Supabase calls."""
    global _source_config_cache, _source_config_ts
    now = time.time()
    if _source_config_cache and (now - _source_config_ts) < SOURCE_CONFIG_TTL:
        return dict(_source_config_cache)
    if not (SUPABASE_URL and SUPABASE_KEY): return {}
    try:
        r = requests.get(f"{SUPABASE_URL}/rest/v1/source_config?select=*",
                         headers=supa_headers(), timeout=8)
        if r.status_code == 200:
            cfg = {row["id"]: row.get("enabled", True) for row in r.json()}
            _source_config_cache = cfg
            _source_config_ts    = now
            return dict(cfg)
    except Exception as e:
        log.error(f"[SUPABASE] get_source_config: {e}")
    return {}

def supa_set_source_config(source_id:str, enabled:bool, updated_by:str) -> bool:
    global _source_config_cache, _source_config_ts
    _source_config_cache = {}   # invalidate cache on write
    _source_config_ts    = 0.0
    if not (SUPABASE_URL and SUPABASE_KEY): return False
    try:
        h = {**supa_headers(),"Prefer":"resolution=merge-duplicates,return=representation"}
        r = requests.post(f"{SUPABASE_URL}/rest/v1/source_config", headers=h,
            json={"id":source_id,"enabled":enabled,"updated_by":updated_by,"updated_at":datetime.now(timezone.utc).isoformat()}, timeout=8)
        return r.status_code in (200,201)
    except Exception as e: log.error(f"[SUPABASE] set_source_config: {e}"); return False

# Purge acks older than 1 year
def supa_purge_old_acks():
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        requests.delete(f"{SUPABASE_URL}/rest/v1/acknowledgments?acknowledged_at=lt.{cutoff}", headers=supa_headers(), timeout=10)
        log.info("[SUPABASE] Old acks purged")
    except Exception as e: log.error(f"[SUPABASE] purge_acks: {e}")


# ─── CNX STACK ASSET INVENTORY ───────────────────────────────────────────────
# Derived from SolarWinds infrastructure + software inventory
# Used to auto-tag advisories that affect Concentrix's actual environment
# Structure: vendor_keyword → {products, eol, tier}
#   tier: "network" | "endpoint" | "server" | "app"
#   eol: True = End-of-Life/End-of-Support (cannot be patched, only mitigated)

CNX_STACK = {
    # ── NETWORK DEVICES ────────────────────────────────────────────────────────
    "cisco": {
        "tier": "network",
        "products": [
            # ASA Firewalls
            "ASA 5508","ASA 5510","ASA 5515","ASA 5516","ASA 5525","ASA 5545",
            "ASA 5550","ASA 5585","Firepower 1150","Firepower 2110",
            # Catalyst Switches
            "Catalyst 2960","Catalyst 29xx","Catalyst 37xx","Catalyst 38xx",
            "Catalyst 3560","Catalyst 3650","Catalyst 3850",
            "Catalyst 4506","Catalyst 4507","Catalyst 4510","Catalyst 4500",
            "Catalyst 6506","Catalyst 6509","Catalyst 65xx",
            "C9200","C9300","C9500","Catalyst 9200","Catalyst 9300","Catalyst 9500",
            # Routers
            "ISR 2811","ISR 2911","ISR 2951","ISR 3925","ISR 3945",
            "ISR 4331","ISR 4351","ISR 4431","ISR 4451","ISR4451",
            "Catalyst 8300","ASR 1001",
            # Nexus
            "Nexus 9372","Nexus 3172",
            # IOS versions in estate
            "IOS","IOS XE",
        ],
        "eol_products": [
            # EOL ASA versions (9.1, 9.2, 9.6, 9.8 on some platforms)
            "ASA 5510","ASA 5550",
            # EOL Switches
            "Catalyst 2960","Catalyst 37xx","Catalyst 3560","Catalyst 6509",
            "Catalyst 6506","Catalyst 65xx","Catalyst 4506","Catalyst 4507",
            # EOL Routers
            "ISR 2811","ISR 2911","ISR 2951","ISR 3925","ISR 3945",
        ]
    },
    "fortinet": {
        "tier": "network",
        "products": ["FortiGate","FortiOS","FortiClient","FortiClient VPN",
                     "FortiManager","FortiAnalyzer","FortiNAC"],
        "eol_products": []
    },

    # ── SERVERS & OS ───────────────────────────────────────────────────────────
    "microsoft": {
        "tier": "server",
        "products": [
            "Windows Server","Windows 2019","Windows 2022","Windows 2016",
            "Windows 2012","Active Directory","Domain Controller",
            "SQL Server","IIS","MSXML","Office 365","Outlook","Excel",
            "PowerPoint","Word","Publisher","Access","Visio","OneNote",
            "Skype for Business","Teams","Edge","OneDrive",
            "System Center","SCCM","Silverlight","Visual Studio",
        ],
        "eol_products": [
            # EOL — no more security patches
            "Windows 2012","Windows Server 2012","Windows 2008",
            "Silverlight","Visual Studio 2008",
        ]
    },
    "vmware": {
        "tier": "server",
        "products": ["ESX","ESXi","vSphere","Horizon Client","Horizon",
                     "VMware Tools","vCenter","Workspace ONE"],
        "eol_products": []
    },
    "netapp": {
        "tier": "server",
        "products": ["NetApp","ONTAP","NetApp Cluster","NFS","CIFS"],
        "eol_products": []
    },
    "oracle": {
        "tier": "server",
        "products": ["Oracle Linux","WebLogic","Oracle DB","Oracle Database","Java","JDK",
                     "Oracle Linux Server"],
        "eol_products": [
            "WebLogic 10.3","WebLogic 12.2.1.3",
        ]
    },
    "linux": {
        "tier": "server",
        "products": ["Linux","Red Hat","RHEL","CentOS","Ubuntu","Debian",
                     "net-snmp","OpenSSL","curl","libcurl","glibc",
                     "kernel","OpenSSH","httpd","Apache"],
        "eol_products": [
            "CentOS 6","CentOS 7","RHEL 6","RHEL 7","Ubuntu 18.04",
        ]
    },

    # ── ENDPOINT / APPS ────────────────────────────────────────────────────────
    "citrix": {
        "tier": "endpoint",
        "products": ["Citrix Workspace","Citrix ADC","NetScaler",
                     "Citrix Gateway","XenApp","XenDesktop","Virtual Apps",
                     "Citrix Online Plugin","Self-Service"],
        "eol_products": [
            "Citrix Online Plugin","XenApp 6","XenDesktop 7.6",
        ]
    },
    "palo alto": {
        "tier": "network",          # PAN-OS / Prisma / GlobalProtect gateways are firewalls (Cortex XDR → endpoint, see _TIER_RULES)
        "products": ["GlobalProtect","PAN-OS","Cortex XDR","Prisma"],
        "eol_products": [
            "GlobalProtect 5.2",  # 5.2.12 in estate — EOL
        ]
    },
    "ivanti": {
        "tier": "network",          # Connect Secure / Pulse Secure are VPN gateways
        "products": ["Pulse Secure","Ivanti Connect Secure","Ivanti VPN",
                     "Ivanti Secure Access","Pulse Application Launcher"],
        "eol_products": [
            "Pulse Secure 9.1",  # CRITICAL EOL — actively exploited
        ]
    },
    "crowdstrike": {
        "tier": "endpoint",
        "products": ["CrowdStrike Falcon","Falcon Sensor","CrowdStrike Windows Sensor"],
        "eol_products": []
    },
    "apache": {
        "tier": "app",
        "products": ["Log4j","Log4j2","Tomcat","Apache HTTP","Struts",
                     "Log4j Core","log4j"],
        "eol_products": [
            "Log4j 1.x","Log4j 1.2",  # EOL — critical, 2055 installs in estate
            "Tomcat 6","Tomcat 7","Tomcat 8",
        ]
    },
    "verint": {
        "tier": "app",
        "products": ["Verint","Impact360","Workforce Optimization","WFO",
                     "Verint Desktop","Verint Recorder"],
        "eol_products": []
    },
    "avaya": {
        "tier": "app",
        "products": ["Avaya","Communication Manager","Avaya AES","Session Manager",
                     "Avaya CMS","Avaya Agent","Media Gateway","G430","G450"],
        "eol_products": [
            "Communication Manager 6","Communication Manager 7",
        ]
    },
    "genesys": {
        "tier": "app",
        "products": ["Genesys","GenesysCloud","CCPulse","Outbound Contact",
                     "Genesys Workspace"],
        "eol_products": []
    },
    "sap": {
        "tier": "app",
        "products": ["SAP","BusinessObjects","SAP GUI","WebLogic","HANA",
                     "SAP Crystal Reports"],
        "eol_products": [
            "BusinessObjects 4.0","BusinessObjects 4.1",
        ]
    },
    "mozilla": {
        "tier": "endpoint",
        "products": ["Firefox","Firefox ESR","Thunderbird"],
        "eol_products": []
    },
    "zscaler": {
        "tier": "endpoint",
        "products": ["Zscaler","Zscaler Client Connector","ZIA","ZPA"],
        "eol_products": []
    },
    "netskope": {
        "tier": "endpoint",
        "products": ["Netskope","Netskope Client"],
        "eol_products": []
    },
    "adobe": {
        "tier": "endpoint",
        "products": ["Adobe Acrobat","Adobe Reader","Illustrator","Photoshop",
                     "Adobe Bridge","Adobe Substance","Adobe Creative Cloud"],
        "eol_products": []
    },
    "arista": {
        "tier": "network",
        "products": ["Arista","EOS"],
        "eol_products": []
    },
    "brocade": {
        "tier": "network",
        "products": ["Brocade","ICX","Ruckus"],
        "eol_products": [
            "ICX 6450",  # EOL switch in estate
        ]
    },
}

# Flat lookup: normalised keyword → (vendor_key, tier, eol_list)
# Built once at startup for O(1) matching during advisory processing
_CNX_VENDOR_KEYWORDS: dict = {}   # keyword/alias -> vendor_key
_CNX_PRODUCT_KEYWORDS: list = []  # list of (keyword_lower, vendor_key, is_eol)

# Product names that are also everyday words or generic terms. On their own they matched
# "WordPress", "Edge Decor", "gain access", "security teams", Maven "Java" packages,
# Windows "kernel"… — so they only count when their vendor is named in the same text.
_CNX_AMBIGUOUS = {
    "word", "edge", "access", "teams", "excel", "outlook", "publisher", "visio",
    "onenote", "onedrive", "powerpoint", "horizon", "prisma", "eos", "ios",
    "java", "kernel", "hana", "nfs", "cifs", "self-service",
}

# Feed ids / spellings that also name a CNX vendor (e.g. the "paloalto" feed)
_CNX_VENDOR_ALIASES = {"palo alto": ["paloalto", "palo-alto"], "microsoft": ["msrc"], "crowdstrike": ["crowdstrike_blog"]}

def _build_cnx_lookup():
    """One combined whole-word regex over every vendor/alias/product keyword.
    Scanning each text once is far faster than one regex per keyword."""
    global _CNX_RX
    for vendor_key, info in CNX_STACK.items():
        for name in [vendor_key.lower()] + _CNX_VENDOR_ALIASES.get(vendor_key, []):
            _CNX_VENDOR_KEYWORDS[name] = vendor_key
        for prod in info["products"]:
            _CNX_PRODUCT_KEYWORDS.append((prod.lower(), vendor_key, prod in info.get("eol_products", [])))
        for prod in info.get("eol_products", []):
            _CNX_PRODUCT_KEYWORDS.append((prod.lower(), vendor_key, True))
    # longest first so "ios xe" wins over "ios" at the same position
    kws = sorted(set(_CNX_VENDOR_KEYWORDS) | {k for k, _, _ in _CNX_PRODUCT_KEYWORDS}, key=len, reverse=True)
    _CNX_RX = re.compile(r"(?<![a-z0-9])(" + "|".join(map(re.escape, kws)) + r")(?![a-z0-9])")
_CNX_RX = None
_build_cnx_lookup()

# These vendor names are too broad on their own: "Linux" is just a platform in a Chrome/Firefox/Zoom
# release note, and Adobe ships Experience Manager / ColdFusion / Commerce that are not in the
# inventory. They count only when a specific inventory product (not the bare vendor word) is named.
_CNX_NEEDS_PRODUCT = {"linux", "adobe", "apache", "ivanti", "oracle"}

# A vendor's default tier is wrong for some of its products (Palo Alto: firewall vs Cortex XDR agent,
# Citrix: NetScaler ADC vs Workspace app, Microsoft: Windows Server vs Office, VMware: ESXi vs Horizon
# Client, Fortinet: FortiGate vs FortiClient). First matching rule wins; no match → the vendor default.
_TIER_RULES = {
    "palo alto": [(r"cortex xdr|\btraps\b|globalprotect app", "endpoint")],
    "citrix":    [(r"netscaler|citrix adc|citrix gateway|application delivery controller", "network")],
    "fortinet":  [(r"fortigate|fortios|fortimanager|fortianalyzer|fortinac|fortiproxy|fortiswitch|fortiweb", "network"),
                  (r"forticlient", "endpoint")],
    "microsoft": [(r"windows server|sql server|active directory|domain controller|\biis\b|exchange server|system center|sccm|hyper-v|sharepoint", "server"),
                  (r"\boffice\b|outlook|\bexcel\b|powerpoint|onenote|onedrive|microsoft edge|skype for business|microsoft teams|\bvisio\b|\bpublisher\b", "endpoint")],
    "vmware":    [(r"\besxi?\b|vcenter|vsphere|\bnsx\b|aria", "server"),
                  (r"horizon client|workspace one|vmware tools|workstation|fusion", "endpoint")],
    "adobe":     [(r"experience manager|coldfusion|commerce|magento", "app")],
}
_TIER_RULES = {v: [(re.compile(rx), t) for rx, t in rules] for v, rules in _TIER_RULES.items()}


def match_cnx_stack(advisory: dict) -> dict:
    """
    Check if an advisory affects Concentrix's asset inventory.
    Returns dict: {matched: bool, vendors: list, tier: str, eol: bool, eol_products: list}
    Matches against: advisory vendor, title, summary, affected_products
    """
    text = " ".join([
        "" if advisory.get("source") in ("ubuntu", "debian", "redhat") else (advisory.get("vendor") or ""),
        (advisory.get("title") or ""),
        (advisory.get("title_raw") or ""),
        (advisory.get("summary") or ""),
        " ".join(advisory.get("products") or []),
        # distro feeds cover thousands of packages: the feed name must not count as "Linux"/"Ubuntu"
        "" if advisory.get("source") in ("ubuntu", "debian", "redhat") else (advisory.get("source") or ""),
    ]).lower().replace("citirx", "citrix")   # typo seen in a Citrix-authored CVE record

    # Distro notices list every release they cover in the body ("Ubuntu 18.04 ESM", "RHEL 7 ELS").
    # An old release counts as end-of-life only when the notice title itself is about it.
    title_text = ((advisory.get("title") or "") + " " + (advisory.get("title_raw") or "")).lower()
    distro_feed = advisory.get("source") in ("ubuntu", "debian", "redhat")

    matched_vendors = set()
    matched_tier = None
    tier_vendor = None
    is_eol = False
    eol_products = []

    found = {m.group(1) for m in _CNX_RX.finditer(text)}   # whole-word hits only
    # A vendor named only in the summary is usually a passing mention ("browsers such as Firefox",
    # "runs on Linux", a Siemens notice citing a Microsoft component). For structured advisories the
    # vendor/product must appear in the advisory's own vendor, title, product or source fields.
    # Distro feeds (their text is all package names) and news items keep their own rules.
    if not advisory.get("isNews") and advisory.get("source") not in ("ubuntu", "debian", "redhat"):
        own_text = " ".join([
            advisory.get("vendor") or "", advisory.get("title") or "", advisory.get("title_raw") or "",
            " ".join(advisory.get("products") or []), advisory.get("source") or "",
        ]).lower().replace("citirx", "citrix")
        found &= {m.group(1) for m in _CNX_RX.finditer(own_text)}
    # "BOSH vCenter CPI" is a Tanzu/BOSH plugin, not vCenter itself
    if "vcenter cpi" in text:
        found.discard("vcenter")

    # Vendor-level match
    named_vendors = {_CNX_VENDOR_KEYWORDS[k] for k in found if k in _CNX_VENDOR_KEYWORDS}
    for vendor_key in named_vendors:
        matched_vendors.add(vendor_key)
        matched_tier = CNX_STACK[vendor_key]["tier"]
        tier_vendor = vendor_key

    # Product-level match (ambiguous names need their vendor named too)
    product_vendors = set()
    strong_vendors = set()      # vendors with a product hit that is not just the vendor word itself
    for prod_kw, vendor_key, prod_eol in _CNX_PRODUCT_KEYWORDS:
        if prod_kw not in found:
            continue
        if prod_kw in _CNX_AMBIGUOUS and vendor_key not in named_vendors:
            continue
        product_vendors.add(vendor_key)
        if prod_kw not in _CNX_VENDOR_KEYWORDS:
            strong_vendors.add(vendor_key)
        matched_vendors.add(vendor_key)
        matched_tier = CNX_STACK[vendor_key]["tier"]
        tier_vendor = vendor_key
        if prod_eol and not (distro_feed and vendor_key == "linux" and prod_kw not in title_text):
            is_eol = True
            eol_products.append(prod_kw)

    # Broad vendor names need a real product hit (see _CNX_NEEDS_PRODUCT)
    for v in _CNX_NEEDS_PRODUCT:
        if v in matched_vendors and v not in strong_vendors:
            matched_vendors.discard(v)
    if matched_vendors and tier_vendor not in matched_vendors:
        tier_vendor = sorted(matched_vendors)[0]
        matched_tier = CNX_STACK[tier_vendor]["tier"]

    # Vendor-authored CVE records (oem_*) cover the vendor's whole portfolio — count them
    # only when a product in the CNX inventory is named. (Adobe: 542 CVEs, 142 for products
    # in the stack; Experience Manager / ColdFusion / Commerce stay in the feed, untagged.)
    # Only the record's own vendor counts — "Spring for Apache Kafka" is not an Apache/Linux hit.
    # Same for CNA-published CVE records (Oracle's quarterly CPU lists Hyperion, AutoVue, …).
    source = str(advisory.get("source") or "")
    oem_vendor = source[4:] if source.startswith("oem_") else None
    if source == "cvelist_github" and str(advisory.get("vendor") or "").lower() in CNX_STACK:
        oem_vendor = str(advisory["vendor"]).lower()
    if oem_vendor:
        matched_vendors &= product_vendors & {oem_vendor}
        if matched_vendors:
            matched_tier = CNX_STACK[oem_vendor]["tier"]
            tier_vendor = oem_vendor

    # News articles mention vendors in passing ("Apache Axis", "Microsoft said…"): tag only
    # when an inventory product is named, not on the vendor name alone.
    if advisory.get("isNews") and not oem_vendor:
        strict = {v for kw, v, _ in _CNX_PRODUCT_KEYWORDS      # bare "Apache" = any Apache project
                  if kw in found and kw != "apache" and (kw not in _CNX_AMBIGUOUS or v in named_vendors)}
        matched_vendors &= strict
        if matched_vendors and not any(CNX_STACK[v]["tier"] == matched_tier for v in matched_vendors):
            matched_tier = CNX_STACK[sorted(matched_vendors)[0]]["tier"]
            tier_vendor = sorted(matched_vendors)[0]

    # Product-aware tier (see _TIER_RULES)
    for rx, t in _TIER_RULES.get(tier_vendor, ()):
        if rx.search(text):
            matched_tier = t
            break

    # Special: Log4j is critical — always flag
    if (oem_vendor in (None, "apache")) and (
            re.search(r"\blog4(?:j|shell)\b", text) or "cve-2021-44228" in (advisory.get("cve") or "").lower()):
        matched_vendors.add("apache")
        matched_tier = "app"
        is_eol = True
        eol_products.append("log4j 1.x")

    if not matched_vendors:
        return {"matched": False}

    return {
        "matched": True,
        "vendors": sorted(matched_vendors),
        "tier": matched_tier,
        "eol": is_eol,
        "eol_products": list(set(eol_products)),
    }


# ─── TRUSTED FEED REGISTRY ───────────────────────────────────────────────────
TRUSTED_FEEDS = {
    # Removed 2026-11-01 — URL served a web page, not a feed (0 items, found via the new
    # per-feed item count), and no working official feed exists: apple, citrix, f5,
    # trendmicro, zyxel, aruba, veeam, sap, apache, nginx, cert_in, vmware (Broadcom
    # publishes JSON only), msrc_blog, mandiant, netskope. Their CVEs still arrive via the
    # CVE List (each vendor is its own CNA) and CISA KEV.
    # Removed 2026-10-30 — no working official feed (CVEs still arrive via the CVE List,
    # where each vendor is the CNA): adobe (bulletins moved to Trust Center, email only),
    # android, checkpoint, schneider_ics, trellix (no RSS), forescout (403 to cloud IPs),
    # openssl (site feed mixes news), cvedaily_critical (domain gone), secureworks
    # (blog, acquired by Sophos), bleeping (403 to cloud IPs; other news feeds cover it).

    # ══ TIER 0: MASTER AGGREGATORS — pre-NVD sources for fast CVE response ═
    "cvefeed_high_critical": "https://cvefeed.io/rssfeed/severity/high.xml",
    # PRE-NVD: these publish CVEs hours–days before NIST NVD enriches them
    "ghsa":          "__GHSA_API__",       # GitHub Advisory Database API
    # osv + mitre_cve removed 2026-10-31: both returned 0 items for months (OSV endpoint
    # /v1/vulns doesn't exist; NVD needs pubEndDate). Covered by ghsa + cvelist_github.
    "cvelist_github":"__CVELIST_GITHUB__", # CVEProject/cvelistV5 — ALL CVEs within 1-2h
    "vulncheck_nvd": "__VULNCHECK_API__",  # VulnCheck NVD++ — faster + richer than NIST NVD
    "vulncheck_kev": "__VULNCHECK_KEV__",  # VulnCheck KEV — superset of CISA KEV + exploit intel

    # ══ GOVERNMENT & CERT ════════════════════════════════════════════════════
    "cisa_alerts":        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "cisa_kev":           "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "cisa_ics":           "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
    "ncsc_uk":            "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "cert_eu":            "https://cert.europa.eu/publications/security-advisories-rss",
    "certeu_threat_intel":"https://cert.europa.eu/publications/threat-intelligence-rss",
    "sans_isc":           "https://isc.sans.edu/rssfeed.xml",

    # ══ CVE / EXPLOIT DATABASES ══════════════════════════════════════════════
    "exploit_db":    "https://www.exploit-db.com/rss.xml",
    "zdi_published": "https://www.zerodayinitiative.com/rss/published/",
    "zdi_upcoming":  "https://www.zerodayinitiative.com/rss/upcoming/",
    "vuldb":         "https://vuldb.com/?rss.recent",

    # ══ OS & PLATFORM ════════════════════════════════════════════════════════
    "msrc":      "https://api.msrc.microsoft.com/update-guide/rss",
    "ms_azure":  "https://www.microsoft.com/releasecommunications/api/v2/azure/rss",
    "ubuntu":    "https://ubuntu.com/security/notices/rss.xml",
    "redhat":    "https://access.redhat.com/security/data/metrics/rhsa.rss",
    "debian":    "https://www.debian.org/security/dsa-long",

    # ══ NETWORK & FIREWALL ═══════════════════════════════════════════════════
    "cisco":     "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "fortinet":  "https://www.fortiguard.com/rss/ir.xml",
    "paloalto":  "https://security.paloaltonetworks.com/rss.xml",
    "sonicwall": "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml",
    "ivanti":    "https://www.ivanti.com/blog/topics/security-advisory/rss",
    "juniper":   "https://supportportal.juniper.net/knowledgerss?type=Security",

    # ══ ENDPOINT SECURITY ════════════════════════════════════════════════════
    "sophos":        "https://www.sophos.com/en-us/security-advisories/feed",
    "crowdstrike_blog": "https://www.crowdstrike.com/blog/feed/",

    # ══ CLOUD & INFRASTRUCTURE ═══════════════════════════════════════════════
    "aws":   "https://aws.amazon.com/security/security-bulletins/feed/",
    "gcp":   "https://cloud.google.com/feeds/gke-security-bulletins.xml",
    "chrome":"https://chromereleases.googleblog.com/feeds/posts/default",

    # ══ MIDDLEWARE / DB / OPEN SOURCE ════════════════════════════════════════
    "mozilla":  "https://blog.mozilla.org/security/feed/",
    "oracle":   "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml",
    "splunk":   "https://advisory.splunk.com/feed.xml",

    # ══ ENTERPRISE APPS (NEW) ════════════════════════════════════════════════
    "atlassian": "https://jira.atlassian.com/sr/jira.issueviews:searchrequest-rss/temp/SearchRequest.xml?jqlQuery=labels+%3D+advisory+ORDER+BY+created+DESC&tempMax=50",
    "gitlab":    "https://about.gitlab.com/security-releases.xml",
    "solarwinds":"https://www.solarwinds.com/shared-content/rss-feed/solarwinds-cve-rss-feed.xml",

    # ══ ICS / OT (NEW) ═══════════════════════════════════════════════════════
    "siemens_ics":      "https://cert-portal.siemens.com/productcert/rss/advisories.atom",  # Siemens ProductCERT

    # ══ YOUR STACK ═══════════════════════════════════════════════════════════
    "proofpoint": "https://www.proofpoint.com/us/rss.xml",

    # ══ THREAT INTEL ══════════════════════════════════════════════════════════
    "talos":       "https://feeds.feedburner.com/feedburner/Talos",
    "unit42":      "https://unit42.paloaltonetworks.com/feed/",
    "msft_ti":     "https://www.microsoft.com/en-us/security/blog/feed/",
    "recorded_fut":"https://therecord.media/feed/",

    # ══ NEWS & COMMUNITY ══════════════════════════════════════════════════════
    "krebs":        "https://krebsonsecurity.com/feed/",
    "hackernews":   "https://feeds.feedburner.com/TheHackersNews",
    "securityweek": "https://www.securityweek.com/feed/",
    "darkreading":  "https://www.darkreading.com/rss.xml",
    "helpnetsec":   "https://www.helpnetsecurity.com/feed/",
    "ars_security": "https://arstechnica.com/security/feed/",
    "wired_sec":    "https://www.wired.com/feed/category/security/latest/rss",
    "schneier":     "https://www.schneier.com/feed/atom/",

    # ══ RESEARCH / BLOGS (NEWS_SOURCES classification) ═══════════════════════
    "eset":         "https://www.welivesecurity.com/en/feed/",
    "malwarebytes": "https://www.malwarebytes.com/blog/feed/",
    "sentinelone":  "https://www.sentinelone.com/labs/feed/",
    "project_zero": "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "cloudflare":   "https://blog.cloudflare.com/tag/security/rss/",
    "okta":         "https://developer.okta.com/feed.xml",
    "docker":       "https://www.docker.com/blog/category/security/feed/",
}

# Direct-from-OEM CVE records for CNX vendors with no working feed (see OEM_CNA_SOURCES)
TRUSTED_FEEDS.update({k: "__OEM_CNA__" for k in (
    "oem_vmware", "oem_citrix", "oem_netapp", "oem_sap", "oem_adobe", "oem_apache",
    "oem_arista", "oem_brocade", "oem_zscaler", "oem_netskope", "oem_crowdstrike", "oem_avaya")})
SOURCE_COUNT = len(TRUSTED_FEEDS)

# OEM/Vendor Tier 1 — direct vendor PSIRTs (structured, authoritative)
OEM_TIER1 = {
    # Endpoint / OS
    "msrc","sophos","apple","ubuntu","redhat","debian","android","trellix","trendmicro",
    # Network / Firewall
    "cisco","fortinet","paloalto","juniper","f5","sonicwall","checkpoint","aruba","zyxel",
    # Identity / Access / Remote
    "ivanti","citrix",
    # Virtualisation / Cloud
    "vmware","aws","gcp","ms_azure",
    # Enterprise Apps
    "oracle","sap","adobe","splunk","veeam","solarwinds","forescout",
    # Collaboration / DevOps
    "atlassian","gitlab",
    # Browser / Runtime
    "mozilla","openssl","chrome","apache",
    # Government / CERT
    "cisa_kev","cisa_alerts","cisa_ics","ncsc_uk","cert_eu","cert_in",
    # ICS / OT
    "siemens_ics","schneider_ics",
    # Blog variants (structured advisories mixed with posts)
    "msrc_blog",
    # Pre-NVD aggregators (authoritative CVE data)
    "ghsa","mitre_cve","vulncheck_nvd","vulncheck_kev","cvelist_github",
}

# Research / Exploit Intel — NOT vendor PSIRTs; published before vendor patches exist.
# These are valuable threat intel but have different SLA expectations:
# - ZDI publishes disclosures on their own timeline, patch may not exist
# - Exploit-DB shows public PoC exists (exploitation signal, not a patch advisory)
# SLA for research sources = awareness window, not remediation deadline
RESEARCH_SOURCES = {
    "zdi_published",  # Zero Day Initiative — vendor-notified but not always patched
    "zdi_upcoming",   # ZDI upcoming disclosures — definitely no patch yet
    "exploit_db",     # Exploit-DB — PoC exploit published, may predate vendor patch
    "project_zero",   # Google Project Zero — advanced research, often pre-patch
    "vuldb",          # VulDB — aggregator, mix of early disclosures
}

# ─── STARTUP LOG ──────────────────────────────────────────────────────────────
log.info(f"🛡️  Security Advisory Proxy v2 — port {PORT}")
log.info(f"   Sources   : 148 monitored / {SOURCE_COUNT} active feeds (+ GHSA/OSV/MITRE/VulnCheck pre-NVD)")
log.info(f"   VulnCheck : {'✅ API key set' if VULNCHECK_API_KEY else '⚠️  No API key (set VULNCHECK_API_KEY for pre-NVD data)'}")
log.info(f"   Email     : {'✅ SendGrid' if SENDGRID_API_KEY else '⚠️  No SendGrid'}")
log.info(f"   Auth      : {'✅ Access code set' if ACCESS_CODE else '⚠️  No access code'}")
log.info(f"   Viewer    : {'✅ Read-only code set' if VIEWER_ACCESS_CODE else 'ℹ️  No viewer code (read-only sharing disabled)'}")
log.info(f"   Teams     : {'✅ Webhook set' if TEAMS_WEBHOOK else '⚠️  No webhook'}")
log.info(f"   Supabase  : {'✅ Persistent storage' if SUPABASE_URL else '⚠️  Memory only'}")

# ─── HELPERS ──────────────────────────────────────────────────────────────────


# Sources where ALL items are considered zero-day / actively exploited by definition
ZERO_DAY_SOURCES = {
    "cisa_kev",       # CISA Known Exploited Vulnerabilities — confirmed active exploitation
    "zdi_published",  # Zero Day Initiative published advisories
    "exploit_db",     # Exploit-DB — public exploits exist
}

# News/blog sources — these are articles, not structured advisories
NEWS_SOURCES = {
    # General security news
    "krebs","bleeping","hackernews","securityweek","darkreading","helpnetsec",
    "ars_security","wired_sec","schneier","sans_isc",
    # Threat intelligence blogs (articles, not structured advisories)
    "mandiant","talos","unit42","msft_ti","secureworks","recorded_fut",
    "crowdstrike_blog",
    "msrc_blog",
    # Vendor research / blog feeds (not PSIRTs)
    "sentinelone",    # SentinelLabs threat research blog
    "malwarebytes",   # Malwarebytes Labs blog
    "eset",           # WeLiveSecurity (ESET) blog
    "netskope",       # Netskope blog
    "docker",         # Docker security blog
    "okta",           # Okta developer blog
    "cloudflare",     # Cloudflare security blog
    "proofpoint",     # Proofpoint threat intel blog
    "certeu_threat_intel",
    "ms_azure",       # Azure Updates — general updates, not structured CVE advisories
    "cvedaily_critical",  # CVEDaily aggregator — news-style CVE summaries
    "cvefeed_high_critical",  # CVEFeed aggregator
}

SEVERITY_KEYWORDS = {
    # NOTE: bare "critical" removed — OEM feeds (MSRC etc.) embed their own portal severity
    # label ("Critical") in RSS text regardless of CVSS score. This caused CVSS 3.7 → Critical.
    # Instead require it to appear with exploitability context (rce, unauthenticated, etc.)
    "Critical":["cvss 9","cvss 10","remote code execution","rce",
                "zero-day","actively exploited","unauthenticated rce","pre-auth rce",
                "authentication bypass","arbitrary code execution","arbitrary command execution"],
    "High":    ["high severity","cvss 7","cvss 8","privilege escalation","zero day",
                "sql injection","xxe","ssrf","path traversal","deserialization",
                "critical severity"],  # "critical severity" phrase is still a High signal
    "Medium":  ["medium","moderate","cvss 5","cvss 6","denial of service",
                "dos","information disclosure","xss","csrf","open redirect"],
    "Low":     ["low","cvss 1","cvss 2","cvss 3","cvss 4","minor","low severity"],
}

def parse_severity(text:str, source:str="", is_oem:bool=False) -> str:
    # 1) CVSS score — most reliable
    score = extract_cvss_v3(text)
    if score is not None:
        if score >= 9.0: return "Critical"
        if score >= 7.0: return "High"
        if score >= 4.0: return "Medium"
        return "Low"
    # 2) Keyword matching
    t = text.lower()
    for sev, kws in SEVERITY_KEYWORDS.items():
        if any(k in t for k in kws): return sev
    # 3) Source-tier inference: OEM Tier1 with no other signal = High (not Unknown)
    if is_oem: return "High"
    return "Unknown"

def extract_cvss_v3(text:str):
    # CVSSv3.x explicit
    m = re.search(r"CVSS\s*v?3[.\d]*\s*[:\-]?\s*([0-9](?:\.[0-9]+)?)", text, re.IGNORECASE)
    if m:
        try: return round(float(m.group(1)),1)
        except: pass
    # Base Score pattern (common in NVD/MSRC feeds)
    m = re.search(r"Base\s+Score[:\s]+([0-9](?:\.[0-9]+)?)", text, re.IGNORECASE)
    if m:
        try: return round(float(m.group(1)),1)
        except: pass
    # Generic CVSS score
    m = re.search(r"CVSS\s*[:\s=]+([0-9](?:\.[0-9]+)?)", text, re.IGNORECASE)
    if m:
        try:
            v = round(float(m.group(1)),1)
            if 0.0 <= v <= 10.0: return v
        except: pass
    return None

def parse_cvss(text:str): return extract_cvss_v3(text)

def is_zero_day(text:str) -> bool:
    return bool(re.search(
        r"zero.?day|0.?day|actively exploit|in the wild|exploited in|"
        r"wild exploit|known exploit|weaponized|exploited in attacks",
        text, re.IGNORECASE))

def extract_cve(text:str):
    m = re.search(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)
    return m.group(0).upper() if m else None

def extract_all_cves(text:str) -> list:
    return list(dict.fromkeys(
        c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)
    ))

def clean_html(text:str) -> str:
    """Remove HTML tags and clean whitespace."""
    text = re.sub(r"<br\s*/?>", " | ", text or "", flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"&amp;", "&", text)
    text = re.sub(r"&lt;",  "<", text)
    text = re.sub(r"&gt;",  ">", text)
    text = re.sub(r"&nbsp;", " ", text)
    text = re.sub(r"&#\d+;", " ", text)
    return re.sub(r"\s+", " ", text).strip()

def extract_title_from_url(url:str) -> str:
    """Turn a URL path into a readable title as last resort."""
    try:
        path = re.sub(r"https?://[^/]+/", "", url)
        path = re.sub(r"\.\w{2,4}$", "", path)
        path = path.split("?")[0].split("#")[0]
        slug = path.split("/")[-1] or path.split("/")[-2]
        return slug.replace("-", " ").replace("_", " ").title()[:150]
    except:
        return url[:150]

def extract_products(entry) -> list:
    products = []
    # From RSS tags/categories
    for t in (getattr(entry,"tags",[]) or []):
        v = (t.get("term") or t.get("label") or "").strip()
        if v and 2 < len(v) < 60 and v.lower() not in ("security","advisory","update","patch") and v not in products:
            products.append(v)
    cat = (getattr(entry,"category","") or "").strip()
    if cat and cat not in products and 2 < len(cat) < 60:
        products.append(cat)
    return products[:8]

def extract_products_from_text(text:str) -> list:
    """Extract software/product names from advisory text using common patterns."""
    # Common English words/phrases that are NOT product names — block these
    _STOPWORDS = {
        "a", "an", "the", "this", "that", "these", "those", "it", "its",
        "which", "who", "how", "when", "where", "what", "why",
        "and", "or", "but", "not", "with", "from", "for", "via", "by",
        "of", "to", "in", "on", "at", "as", "up", "be", "is", "are",
        "was", "were", "has", "have", "had", "do", "does", "did",
        "can", "could", "may", "might", "will", "would", "should", "shall",
        "all", "any", "some", "no", "only", "also", "more", "other",
        "new", "old", "high", "low", "large", "small", "multiple",
        "remote", "local", "arbitrary", "malicious", "attacker", "user",
        "service", "system", "systems", "server", "client", "network",
        "memory", "code", "data", "file", "files", "access", "privilege",
        "denial", "execution", "escalation", "bypass", "injection",
        "overflow", "disclosure", "authentication", "authorization",
        "vulnerability", "vulnerabilities", "issue", "issues", "flaw",
        "affected", "affects", "impacted", "impacts", "product", "products",
        "attacker", "victim", "request", "response", "packet", "header",
        "buffer", "stack", "heap", "pointer", "null", "integer",
        "crafted", "specially", "successfully", "unauthenticated",
        "could", "allow", "result", "leading", "resulting", "cause",
        "patch", "update", "upgrade", "workaround", "mitigat",
    }

    products = []

    def _is_valid(p: str) -> bool:
        if not p or len(p) < 3 or len(p) > 60:
            return False
        # Reject pure lowercase common words
        if p.lower() in _STOPWORDS:
            return False
        # Reject if ALL words are stopwords (e.g. "a denial")
        words = p.lower().split()
        if all(w in _STOPWORDS for w in words):
            return False
        # Reject strings that are just generic adjective+noun sentence fragments
        if len(words) == 2 and words[0] in {"a","an","the","this","no","all","any"}:
            return False
        # Must have at least one capitalised or version-like token to be a product
        has_proper = any(w[0].isupper() for w in p.split()) or re.search(r"\d", p)
        if not has_proper:
            return False
        return True

    # Ubuntu/Debian package pattern: "package: libfoo, libbar" or "packages libfoo"
    for m in re.finditer(
        r"(?:package[s]?|affected package[s]?)[:\s]+([a-z][a-z0-9\-\+\.]{1,40}(?:\s*,\s*[a-z][a-z0-9\-\+\.]{1,40})*)",
        text, re.IGNORECASE):
        for pkg in m.group(1).split(","):
            p = pkg.strip()
            if p and len(p) > 2 and p not in products:
                products.append(p[:50])

    # "affects X versions Y through Z"
    for m in re.finditer(
        r"(?:affects?|affected|impacts?|impacted|vulnerable|in)\s+"
        r"([A-Z][A-Za-z0-9\s\/\-]{2,40}?)"
        r"(?:\s+version|\s+v\d|[\s,\.;])",
        text, re.IGNORECASE):
        p = m.group(1).strip()
        if _is_valid(p) and p not in products:
            products.append(p[:50])

    # "Product X Y.Z through Y.Z"
    for m in re.finditer(
        r"([A-Z][A-Za-z0-9\s]{2,30}?)\s+(?:version|v)[\s]*([\d\.]+)",
        text, re.IGNORECASE):
        p = m.group(1).strip()
        if _is_valid(p) and p not in products:
            products.append(p[:50])

    return products[:6]

def extract_patch_info(text:str) -> str:
    """Extract solution/patch/remediation sentence from advisory text."""
    patterns = [
        r"(?:solution|patch|fix|remediation|mitigation|workaround|required action|recommended action|apply|update to)[:\s]+([^\|]{20,400})",
        r"(?:users? (?:should|must|are advised to|are recommended to))\s+([^\|]{20,300})",
        r"(?:upgrade|update)\s+to\s+([^\|]{10,200})",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE | re.DOTALL)
        if m:
            result = re.sub(r'\s+', ' ', m.group(1)).strip()
            if len(result) > 15:
                return result[:300]
    return ""

def extract_affected_versions(text:str) -> list:
    """Extract version ranges from advisory text."""
    versions = []
    for m in re.finditer(
        r"(?:versions?|v)[\s]*([\d\.]+(?:\s*(?:through|to|and earlier|and below|before|prior to)\s*[\d\.]+)?)",
        text, re.IGNORECASE):
        v = m.group(0).strip()
        if v not in versions: versions.append(v[:40])
    return versions[:4]

def extract_bug_id(entry, source:str) -> str:
    """Extract advisory/bug number from entry ID, title, or link."""
    patterns = [
        r"(CVE-\d{4}-\d{4,7})",
        r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})",
        r"(FG-IR-\d{2}-\d+)",
        r"(cisco-sa-[a-zA-Z0-9\-]+)",
        r"(MSRC-[A-Z0-9\-]+)",
        r"(ADV\d{6})",
        r"(SA\d{4,8})",
        r"(VMSA-\d{4}-\d{4})",
        r"(JSA\d+)",
        r"(HPSB[A-Z0-9]+)",
        r"(VU#\d+)",
        r"(KB\d{6,8})",
    ]
    combined = f"{getattr(entry,'id','')} {getattr(entry,'title','')} {getattr(entry,'link','')}"
    for pat in patterns:
        m = re.search(pat, combined, re.IGNORECASE)
        if m: return m.group(1).upper()
    return ""

def extract_author(entry) -> str:
    a = (getattr(entry,"author","") or
         getattr(entry,"author_detail",{}).get("name","") or
         getattr(entry,"dc_creator","") or "")
    return a.strip()[:80]

def data_quality(advisory:dict) -> str:
    """Rate advisory data completeness: rich | partial | thin"""
    score = 0
    if advisory.get("cve") or advisory.get("cves"): score += 3
    if advisory.get("cvss"):                         score += 2
    if advisory.get("description","") and len(advisory.get("description","")) > 80: score += 2
    if advisory.get("products"):                     score += 1
    if advisory.get("severity","Unknown") != "Unknown": score += 1
    if advisory.get("patch_info"):                   score += 1
    if score >= 7: return "rich"
    if score >= 3: return "partial"
    return "thin"

def _title_fingerprint(title:str) -> str:
    """Normalised title fingerprint for fuzzy dedup of non-CVE items."""
    t = re.sub(r"[^a-z0-9 ]", "", title.lower())
    words = [w for w in t.split() if len(w) > 3 and w not in
             {"this","that","with","from","have","been","will","your","they","their",
              "security","advisory","update","patch","vulnerability","issue","fixes"}]
    return " ".join(sorted(words[:8]))  # sort so word-order differences don't matter

VENDOR_NORMALISE={"microsoft corporation":"Microsoft","microsoft corp":"Microsoft","msrc":"Microsoft","cisco systems":"Cisco","cisco systems, inc.":"Cisco","google llc":"Google","google inc":"Google","apple inc":"Apple","apple inc.":"Apple","oracle corporation":"Oracle","oracle corp":"Oracle","adobe inc":"Adobe","vmware inc":"VMware","vmware, inc":"VMware","fortinet inc":"Fortinet","fortinet, inc":"Fortinet","palo alto networks":"Palo Alto Networks","check point software":"Check Point","f5 networks":"F5","f5, inc":"F5","citrix systems":"Citrix","solarwinds corporation":"SolarWinds","ivanti inc":"Ivanti","ivanti, inc":"Ivanti","red hat inc":"Red Hat","red hat, inc":"Red Hat","canonical ltd":"Canonical","apache software foundation":"Apache","the apache software foundation":"Apache","mozilla foundation":"Mozilla","mozilla corporation":"Mozilla","sap se":"SAP","siemens ag":"Siemens","schneider electric":"Schneider Electric","atlassian pty ltd":"Atlassian","atlassian corp":"Atlassian","gitlab inc":"GitLab","gitlab b.v.":"GitLab","sonicwall inc":"SonicWall","sonicwall, inc":"SonicWall","trend micro inc":"Trend Micro","trend micro, inc":"Trend Micro","veeam software":"Veeam","splunk inc":"Splunk","zyxel communications":"Zyxel","aruba networks":"Aruba","hewlett packard enterprise":"HPE"}
def normalise_vendor(raw:str)->str:
    if not raw: return raw
    return VENDOR_NORMALISE.get(raw.strip().lower(),raw.strip())

# Source priority for cross-source merge — higher number = higher trust
# When two sources conflict on CVSS/severity, higher priority source wins
SOURCE_PRIORITY = {
    # OEM Direct — most authoritative for their own products
    "msrc":12, "cisco":12, "fortinet":12, "paloalto":12, "juniper":12,
    "ivanti":12, "vmware":12, "sap":12, "oracle":12, "adobe":12,
    "apple":12, "android":12, "chrome":12, "mozilla":12, "solarwinds":12,
    "checkpoint":12, "f5":12, "citrix":12, "aruba":12, "zyxel":12,
    "splunk":12, "veeam":12, "sophos":12, "trellix":12, "trendmicro":12,
    "atlassian":12, "gitlab":12, "debian":12, "redhat":12, "ubuntu":12,
    "openssl":12, "apache":12, "nginx":12, "aws":12, "gcp":12,
    "siemens_ics":12, "schneider_ics":12,                    # ICS/OT vendors
    # Government / Official
    "cisa_kev":11,
    "vulncheck_kev":11,
    "nvd":10,
    "nist_nvd":10,
    "cisa_alerts":9, "cisa_ics":9, "cert_eu":9, "cert_in":9,
    "ghsa":9,
    "osv":8,
    "mitre_cve":8,
    "vulncheck_nvd":8,
    "cvelist_github":4,
    # Research / Exploit
    "zdi_published":6, "zdi_upcoming":5, "exploit_db":6,
    "project_zero":7, "vuldb":5,
    # News/Intel
    "sans_isc":5, "ncsc_uk":7,
}

def _src_priority(source:str) -> int:
    """Return source trust priority — higher = more authoritative."""
    if source.startswith("oem_"):
        return 12          # vendor's own CVE record — same trust as a vendor PSIRT feed
    return SOURCE_PRIORITY.get(source, 5)


_GENERIC_TITLE_RX = re.compile(
    r"advance notification|bundled (?:security )?publication|security advisories? (?:bundle|roll-?up)|"
    r"^\s*\w[\w ]{0,30} security (?:advisories|updates|bulletins?) (?:for|-|—)\s+\w+ \d{4}\s*$", re.I)
def _is_generic_title(t) -> bool:
    """A publication notice / roll-up headline rather than a description of one vulnerability."""
    return bool(t) and bool(_GENERIC_TITLE_RX.search(str(t)))

def dedupe_and_enrich(items:list) -> list:
    """
    Cross-source CVE deduplication with intelligent field merging.

    Strategy:
    - Items pre-sorted: OEM first, then by severity, then by date
    - Match by: CVE ID (primary), URL/ID (secondary), fuzzy title (news only)
    - On merge: best field from highest-priority source always wins
    - Accumulate: sources_list, cves array, tags, products across all sources
    - KEV/ZeroDay/isOEM flags: OR-merge (if ANY source says true, result is true)
    """
    seen_cve   = {}   # CVE-ID → out index
    seen_url   = {}   # advisory ID/URL → out index
    seen_title = {}   # fuzzy title fingerprint → out index (news only)
    out        = []

    merged_count = 0

    for a in items:
        cve = (a.get("cve") or "").upper().strip()
        uid = a.get("id","").strip()
        tfp = _title_fingerprint(a.get("title","")) if not cve else ""

        # ── Find match ────────────────────────────────────────────────────────
        merge_idx = None
        if cve and cve.startswith("CVE-"):
            merge_idx = seen_cve.get(cve)
        if merge_idx is None:
            merge_idx = seen_url.get(uid)
        if merge_idx is None and tfp and len(tfp) > 10:
            merge_idx = seen_title.get(tfp)

        if merge_idx is not None:
            # ── Merge into existing record ────────────────────────────────────
            merged_count += 1
            ex  = out[merge_idx]
            src = a.get("source","")
            ex_priority = _src_priority(ex.get("source",""))
            new_priority = _src_priority(src)

            # Accumulate source list
            sl = ex.get("sources_list", [ex.get("source","")])
            if src and src not in sl:
                sl.append(src)
            ex["sources_list"] = sl
            ex["source_count"] = len(sl)
            ex["merged"] = True   # this record absorbed other sources (was "duplicate_cve" — misread as "is a duplicate")

            # Accumulate CVE array (union of all CVEs from all sources)
            all_cves = set(ex.get("cves") or ([ex["cve"]] if ex.get("cve") else []))
            all_cves.update(a.get("cves") or ([a["cve"]] if a.get("cve") else []))
            all_cves.discard("")
            if all_cves:
                ex["cves"] = sorted(all_cves)

            # Accumulate tags (union)
            ex_tags = set(ex.get("tags") or [])
            new_tags = set(a.get("tags") or [])
            if new_tags - ex_tags:
                ex["tags"] = sorted(ex_tags | new_tags)

            # Accumulate affected products (union, deduplicated)
            ex_prods = ex.get("products") or []
            new_prods = a.get("products") or []
            merged_prods = list({p for p in (ex_prods + new_prods) if p})
            if merged_prods:
                ex["products"] = merged_prods[:20]  # cap at 20

            # Boolean OR-merge — if ANY source confirms, it's true
            if a.get("zeroDay"):        ex["zeroDay"]        = True
            if a.get("isOEM"):          ex["isOEM"]          = True
            if a.get("isKev") or a.get("source","") in ("cisa_kev","CISA KEV","vulncheck_kev"):
                ex["isKev"] = True

            # Field quality merge — higher priority source wins on conflict
            # Lower priority source fills gaps only
            if new_priority >= ex_priority:
                # Higher/equal priority: take better values
                if a.get("cvss") and (not ex.get("cvss") or new_priority > ex_priority):
                    ex["cvss"] = a["cvss"]
                if a.get("severity","Unknown") not in ("Unknown","") and                    (ex.get("severity","Unknown") == "Unknown" or new_priority > ex_priority):
                    ex["severity"] = a["severity"]
                if a.get("description") and (not ex.get("description") or
                   (new_priority > ex_priority and len(a["description"]) > len(ex.get("description","")))):
                    ex["description"] = a["description"]
                if a.get("summary") and not ex.get("summary"):
                    ex["summary"] = a["summary"]
                if a.get("title") and new_priority > ex_priority and len(a.get("title","")) > 10 \
                        and not _is_generic_title(a.get("title")):
                    ex["title"] = a["title"]  # higher priority source has better title
            else:
                # Lower priority: fill gaps only, never overwrite
                if not ex.get("cvss")        and a.get("cvss"):        ex["cvss"]        = a["cvss"]
                if not ex.get("description") and a.get("description"): ex["description"] = a["description"]
                if not ex.get("summary")     and a.get("summary"):     ex["summary"]     = a["summary"]
                if ex.get("severity","Unknown") == "Unknown" and a.get("severity","Unknown") != "Unknown":
                    ex["severity"] = a["severity"]

            # A notice-style headline ("Advance Notification for Publication of ...") never beats a
            # title that names the actual vulnerability, whichever source has the higher priority
            if _is_generic_title(ex.get("title")) and a.get("title") and not _is_generic_title(a.get("title")) \
                    and len(a["title"]) > 10:
                ex["title"] = a["title"]

            # Always take KEV enrichment fields from KEV sources
            if src in ("cisa_kev","CISA KEV","vulncheck_kev"):
                if a.get("required_action"): ex["required_action"] = a["required_action"]
                if a.get("kev_due_date"):    ex["kev_due_date"]    = a["kev_due_date"]
                if a.get("kev_notes"):       ex["kev_notes"]       = a["kev_notes"]

            # Always take exploit info from Exploit-DB / ZDI
            if src in ("exploit_db","zdi_published","zdi_upcoming"):
                if a.get("exploit_refs"): ex["exploit_refs"] = a.get("exploit_refs","")

            # Patch status: most advanced status wins (available > workaround > no_fix > unknown).
            # One vendor saying "no fix" for ITS products must not hide an upstream/distro fix.
            # News articles are ignored — their keyword-inferred status is too noisy.
            _rank = {"available":3, "workaround":2, "no_fix":1, "unknown":0}
            new_ps = a.get("patch_status") or "unknown"
            if not a.get("isNews") and _rank.get(new_ps,0) > _rank.get(ex.get("patch_status") or "unknown",0):
                ex["patch_status"]        = new_ps
                ex["patch_status_source"] = src

            # CWE: take first available
            if not ex.get("cwe") and a.get("cwe"):
                ex["cwe"] = a["cwe"]

        else:
            # ── New record ────────────────────────────────────────────────────
            idx_new = len(out)
            a["sources_list"]  = [a.get("source","")]
            a["source_count"]  = 1
            a["merged"] = False
            if cve and cve.startswith("CVE-"):
                seen_cve[cve] = idx_new
            seen_url[uid] = idx_new
            if tfp and len(tfp) > 10:
                seen_title[tfp] = idx_new
            out.append(a)

    log.info(f"[DEDUPE] {len(items)} -> {len(out)} ({merged_count} duplicates merged, "
             f"{len(items)-len(out)} unique CVEs collapsed)")
    return out


def fmt_ts(dt_str:str) -> str:
    """Return ISO timestamp string."""
    return dt_str or datetime.now(timezone.utc).isoformat()

def _infer_patch_status(text: str) -> str:
    t = text.lower()
    if any(w in t for w in ["no patch","no fix","no update","not yet patched","unpatched"]):
        return "no_fix"
    if any(w in t for w in ["patch available","update available","fixed in","addressed in",
                              "resolved in","upgrade to","apply the","security update","cumulative update"]):
        return "available"
    if any(w in t for w in ["workaround","mitigation","disable","restrict access","temporary fix"]):
        return "workaround"
    return "unknown"


def is_within_window(published_str: str, is_kev: bool = False, is_zero_day: bool = False) -> bool:
    """
    Return True if published date is within the retention window.
    R4 fix: KEV and ZeroDay items use extended windows — they stay exploitable
    long after publication and must not be dropped at 30 days.
    """
    try:
        pub = datetime.fromisoformat(published_str.replace("Z", "+00:00"))
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - pub).days
        if is_kev:      return age_days <= CACHE_RETENTION_DAYS["kev"]
        if is_zero_day: return age_days <= CACHE_RETENTION_DAYS["zeroday"]
        return age_days <= CACHE_RETENTION_DAYS["default"]  # 90d default
    except Exception:
        return True  # If we can't parse, keep the item


def normalise_entry(entry, source:str) -> dict:
    # ── Raw field extraction ──────────────────────────────────────────────
    title_raw = clean_html(getattr(entry,"title","") or "")
    link      = getattr(entry,"link","") or getattr(entry,"id","") or ""

    raw_sum = (getattr(entry,"summary","") or getattr(entry,"description","") or
               (getattr(entry,"content",[{}])[0].get("value","") if hasattr(entry,"content") and entry.content else ""))
    summary = clean_html(raw_sum)[:800]
    full    = clean_html(
        getattr(entry,"content",[{}])[0].get("value","")
        if hasattr(entry,"content") and entry.content else ""
    )[:2000] or summary

    # ── Title cleaning: if title IS a URL, replace with readable slug ──
    is_url_title = bool(re.match(r"https?://", title_raw.strip()))
    if is_url_title and summary:
        # Use first sentence of summary as the title
        first_sent = re.split(r"[.!?]", summary)[0].strip()
        title = first_sent[:200] if len(first_sent) > 15 else extract_title_from_url(link)
    elif is_url_title:
        title = extract_title_from_url(link)
    else:
        title = title_raw[:200]

    # ── Published date ────────────────────────────────────────────────────
    published = ""
    for attr in ["published_parsed","updated_parsed"]:
        val = getattr(entry, attr, None)
        if val:
            try: published = datetime(*val[:6], tzinfo=timezone.utc).isoformat(); break
            except: pass
    if not published: published = datetime.now(timezone.utc).isoformat()

    # ── Drop items outside the fetch window ──────────────────────────────────
    # Note: use ZERO_DAY_SOURCES directly here — is_zero_src not yet assigned
    _is_kev_src = source in ("cisa_kev","CISA KEV","vulncheck_kev")
    _is_zd_src  = source in ZERO_DAY_SOURCES
    if not is_within_window(published, is_kev=_is_kev_src, is_zero_day=_is_zd_src):
        return None

    # ── Updated/Review date ───────────────────────────────────────────────
    updated = ""
    val = getattr(entry, "updated_parsed", None)
    if val:
        try: updated = datetime(*val[:6], tzinfo=timezone.utc).isoformat()
        except: pass

    # ── Enriched extraction ───────────────────────────────────────────────
    combined  = f"{title} {summary} {full}"
    all_cves  = extract_all_cves(combined)

    # Products: RSS tags first, then text mining
    products = extract_products(entry)
    if not products:
        products = extract_products_from_text(combined)
    if not products:
        m = re.search(r"(?:product|affects?|affected)[:\s]+([^\n.]{3,80})", summary, re.IGNORECASE)
        if m:
            candidate = m.group(1).strip()[:60]
            # Reject pure sentence fragments like "a denial of service"
            _words = candidate.lower().split()
            _sw = {"a","an","the","this","denial","service","execution","overflow",
                   "bypass","disclosure","escalation","injection","attacker","user"}
            if not all(w in _sw for w in _words[:3]):
                products = [candidate]

    # Patch/solution info extraction
    patch_info = extract_patch_info(combined)

    # Affected versions extraction
    affected_versions = extract_affected_versions(combined)

    # Bug/advisory ID extraction
    bug_id = extract_bug_id(entry, source)

    is_oem       = source in OEM_TIER1
    is_news      = source in NEWS_SOURCES
    is_zero_src  = source in ZERO_DAY_SOURCES
    is_research  = source in RESEARCH_SOURCES
    # Detect blog/analysis articles mixed into advisory feeds (e.g. CrowdStrike Patch Tuesday posts)
    # Title-based news detection — only for non-OEM sources
    # OEM Tier 1 sources (msrc, cisco, fortinet etc.) NEVER flagged as news by title
    # Keywords are specific enough to catch blog posts but not CVE advisory titles
    BLOG_TITLE_KEYWORDS = [
        "patch tuesday","threat intelligence","threat report","threat roundup",
        "weekly","monthly","recap","roundup","podcast","webinar","interview","whitepaper",
    ]
    title_lower = title.lower()
    is_news_by_title = any(kw in title_lower for kw in BLOG_TITLE_KEYWORDS)
    # Only apply title-based detection if: not already news, not OEM, not a single CVE item
    if not is_news and not is_oem and is_news_by_title and not (all_cves and len(all_cves) >= 1):
        is_news = True
    # URL-path blog detection — catches vendor/OEM developer blog posts regardless of source
    # e.g. developer.okta.com/blog/..., company.com/blog/..., /news/, /post/
    # Only applies if NO CVE ID found (a CVE reference makes it a real advisory)
    BLOG_URL_PATTERNS = ["/blog/", "/blogs/", "/post/", "/posts/", "/article/", "/articles/"]
    if not is_news and not all_cves and link:
        link_lower = link.lower()
        if any(pat in link_lower for pat in BLOG_URL_PATTERNS):
            is_news = True
            is_oem = False  # strip OEM flag from blog posts
    cvss_score   = extract_cvss_v3(combined)
    severity_raw = parse_severity(combined, source=source, is_oem=is_oem)
    # NEWS items capped at Medium — keyword matches on news titles inflate severity
    # Cap is a max index into SEV_LEVELS: 2 = Medium for news, 0 = no cap otherwise.
    # (Was min(..., 0), which floored every non-news item at index 0 = Critical.)
    SEV_LEVELS = ["Critical","High","Medium","Low","Unknown"]
    severity = SEV_LEVELS[max(SEV_LEVELS.index(severity_raw), 2 if is_news else 0)]
    # Zero-day: keyword detection OR source-based inference
    zero_day = is_zero_day(combined) or is_zero_src

    advisory = {
        "id":               all_cves[0] if all_cves else (link or title_raw),
        "title":            title,
        "summary":          summary,
        "description":      full,
        "link":             link,
        "url":              link,
        "published":        published,
        "updated":          updated,
        "severity":         severity,
        "cvss":             cvss_score,
        "cve":              all_cves[0] if all_cves else None,
        "cves":             all_cves[:10],
        "zeroDay":          zero_day,
        "source":           source,
        "vendor":           normalise_vendor(source),
        "products":         products,
        "affected_versions":affected_versions,
        "patch_info":       patch_info,
        "bug_id":           bug_id,
        "author":           extract_author(entry),
        "tags":             [t.get("term","") for t in (getattr(entry,"tags",[]) or []) if t.get("term")][:6],
        "isOEM":            is_oem and not is_research,  # Research sources not OEM
        "isNews":           is_news,
        "isResearch":       is_research,
    }
    advisory["data_quality"]   = data_quality(advisory)
    advisory["fetched_at"]     = datetime.now(timezone.utc).isoformat()
    advisory["patch_status"]   = _infer_patch_status(combined)
    advisory["kev_due_date"]   = ""
    advisory["required_action"]= ""
    advisory["kev_notes"]      = ""
    # CNX Stack matching — tag advisories affecting Concentrix's actual environment
    cnx = match_cnx_stack(advisory)
    advisory["cnxStack"]       = cnx.get("matched", False)
    advisory["cnxTier"]        = cnx.get("tier", "")
    advisory["cnxEol"]         = cnx.get("eol", False)
    advisory["cnxEolProducts"] = cnx.get("eol_products", [])
    advisory["cnxVendors"]     = cnx.get("vendors", [])
    return advisory

# ─── FETCH ────────────────────────────────────────────────────────────────────
# Feeds that block cloud-hosting IPs — use RSS proxy as fallback
# rss2json.com provides a free proxy that fetches from their IP range
RSS_PROXY_URL = "https://api.rss2json.com/v1/api.json?rss_url={url}"

# Known IP-blocked feeds — try direct first, fall back to proxy
IP_BLOCKED_FEEDS = {
    "checkpoint", "forescout", "juniper", "openssl", "android",
    "sophos", "trellix", "adobe", "secureworks", "ivanti",
}

def fetch_via_proxy(key: str, url: str) -> list:
    """Fetch RSS via rss2json proxy — for feeds that block cloud IPs."""
    try:
        proxy_url = RSS_PROXY_URL.format(url=requests.utils.quote(url, safe=""))
        resp = requests.get(proxy_url, timeout=20,
            headers={"User-Agent":"SecurityAdvisoryProxy/2.0"})
        if resp.status_code != 200:
            return []
        data = resp.json()
        if data.get("status") != "ok":
            log.debug(f"[{key}] Proxy returned status: {data.get('status')}")
            return []
        # Convert rss2json format to feedparser-like entries
        items = []
        for item in (data.get("items") or [])[:50]:
            # Build a minimal entry object compatible with normalise_entry
            class FakeEntry:
                pass
            e = FakeEntry()
            e.title       = item.get("title","")
            e.link        = item.get("link","")
            e.id          = item.get("guid") or item.get("link","")
            e.summary     = item.get("description","") or item.get("content","")
            e.description = e.summary
            e.published   = item.get("pubDate","")
            e.updated     = item.get("pubDate","")
            e.tags        = []
            e.author      = item.get("author","")
            normalized = normalise_entry(e, key)
            if normalized: items.append(normalized)
        log.info(f"[{key}] ✅ {len(items)} items via proxy")
        return items
    except Exception as ex:
        log.debug(f"[{key}] Proxy fetch failed: {ex}")
        return []


def fetch_rss(key:str, url:str) -> list:
    if _feed_disabled.get(key,0) > time.time():
        log.debug(f"[{key}] Skipping — auto-disabled")
        return list(cache.get(key,[]))
    with cache_lock:
        if key in cache: return cache[key]
    if key == "mozilla": return fetch_mozilla_json()
    try:
        # Add Accept header for feeds that require it (e.g. GitHub atom)
        extra_hdrs = {"Accept":"application/atom+xml,application/rss+xml,application/xml,text/xml,*/*"} if "github.com" in url else {}
        resp = requests.get(url, timeout=15, headers={
            "User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            **extra_hdrs,
            "Accept":"application/rss+xml,application/atom+xml,application/xml,text/xml,*/*",
        }, allow_redirects=True)
        resp.raise_for_status()
        feed  = feedparser.parse(resp.content)
        items = [x for x in [normalise_entry(e, key) for e in (feed.entries or [])[:50]] if x is not None]
        if feed.bozo and not items: log.debug(f"[{key}] Bozo (XML warning, data still parsed): {feed.bozo_exception}")
        elif items: log.info(f"[{key}] ✅ {len(items)} items")
        with cache_lock: cache[key] = items
        threading.Thread(target=supa_record_feed_metrics,
            args=(key,len(items),items,True,"",0),daemon=True).start()
        _feed_failures[key]=0; _feed_disabled.pop(key,None)
        _note_feed(key, True, count=len(items))
        return items
    except requests.exceptions.SSLError:
        try:
            resp  = requests.get(url, timeout=15, verify=False, headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"})
            feed  = feedparser.parse(resp.content)
            items = [x for x in [normalise_entry(e, key) for e in (feed.entries or [])[:50]] if x is not None]
            log.warning(f"[{key}] SSL bypass — {len(items)} items")
            _note_feed(key, True, insecure_tls=True, count=len(items))
            with cache_lock: cache[key] = items
            threading.Thread(target=supa_record_feed_metrics,
                args=(key,len(items),items,True,"",0),daemon=True).start()
            return items
        except Exception as e2:
            log.error(f"[{key}] SSL fallback: {e2}"); _note_feed(key, False, f"SSL error: {e2}"); return []
    except Exception as e:
        # 403 on known IP-blocked feeds — try RSS proxy fallback before giving up
        if ("403" in str(e) or "Forbidden" in str(e)) and key in IP_BLOCKED_FEEDS:
            log.debug(f"[{key}] 403 — trying RSS proxy fallback")
            items = fetch_via_proxy(key, url)
            if items:
                with cache_lock: cache[key] = items
                threading.Thread(target=supa_record_feed_metrics,
                    args=(key,len(items),items,True,"proxy",0),daemon=True).start()
                _feed_failures[key]=0; _feed_disabled.pop(key,None)
                _note_feed(key, True, count=len(items))
                return items
        log.error(f"[{key}] Failed: {e}")
        threading.Thread(target=supa_record_feed_metrics,
            args=(key,0,[],False,str(e)[:200],0),daemon=True).start()
        _feed_failures[key]=_feed_failures.get(key,0)+1
        _note_feed(key, False, str(e))
        if _feed_failures[key]>=FEED_DISABLE_AFTER:
            _feed_disabled[key]=time.time()+(FEED_RETRY_AFTER_H*3600)
            log.warning(f"[{key}] Auto-disabled after {_feed_failures[key]} failures — retry in {FEED_RETRY_AFTER_H}h")
            if TEAMS_WEBHOOK: threading.Thread(target=lambda k=key,n=_feed_failures.get(key,0):
                requests.post(TEAMS_WEBHOOK,json={"text":f"Feed **{k}** auto-disabled after {n} failures. Retrying in {FEED_RETRY_AFTER_H}h."},timeout=5),daemon=True).start()
        return []

def fetch_mozilla_json() -> list:
    """Fetch Mozilla Security Blog via RSS (JSON endpoint deprecated)."""
    with cache_lock:
        if "mozilla" in cache: return cache["mozilla"]
    try:
        feed = feedparser.parse("https://blog.mozilla.org/security/feed/")
        items = [normalise_entry(e, "mozilla") for e in (feed.entries or [])[:50]]
        items = [i for i in items if i is not None and is_within_window(i.get("published",""))]
        # Mark as OEM
        for i in items: i["isOEM"] = True
        with cache_lock: cache["mozilla"] = items
        log.info(f"[mozilla] ✅ {len(items)} items (RSS)")
        return items
    except Exception as e:
        log.error(f"[mozilla] RSS failed: {e}")
        return []

def fetch_cisa_kev() -> list:
    with cache_lock:
        if "cisa_kev" in cache: return cache["cisa_kev"]
    try:
        resp = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                            timeout=15, headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"})
        resp.raise_for_status()
        items = []
        # Whole retention window, not the first 50 (catalog is newest-first, so 50 ≈ 6 weeks
        # while KEV retention is 2 years — older KEVs were never ingested).
        kev_cut = (datetime.now(timezone.utc) - timedelta(days=CACHE_RETENTION_DAYS["kev"])).strftime("%Y-%m-%d")
        for v in resp.json().get("vulnerabilities",[]):
            if (v.get("dateAdded") or "") < kev_cut:
                continue
            cve_id = v.get("cveID","")
            title  = f"{cve_id} — {v.get('vulnerabilityName','')}"
            summary= (f"{v.get('shortDescription','')} | Vendor: {v.get('vendorProject','')} | "
                      f"Product: {v.get('product','')} | Required Action: {v.get('requiredAction','')}")
            due_date     = v.get("dueDate","")
            required_act = v.get("requiredAction","")
            kev_notes    = v.get("notes","")
            patch_status = "available" if any(w in required_act.lower() for w in
                           ["apply","update","patch","upgrade","install","remediat"]) else "workaround"
            items.append({"id":cve_id,"title":title,"summary":summary,"description":summary,
                "link":f"https://nvd.nist.gov/vuln/detail/{cve_id}","url":f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "published":v.get("dateAdded",datetime.now(timezone.utc).isoformat()),
                "severity":"Critical","cvss":None,"cve":cve_id,"cves":[cve_id],"zeroDay":True,
                "source":"CISA KEV","vendor":normalise_vendor(v.get("vendorProject","")) or "CISA",
                "products":[f"{v.get('vendorProject','')} {v.get('product','')}".strip()],"author":"",
                "tags":["KEV"]+(["ransomware"] if v.get("knownRansomwareCampaignUse")=="Known" else []),
                "isOEM":True,"isKev":True,
                "fetched_at":datetime.now(timezone.utc).isoformat(),
                "kev_due_date":due_date,"required_action":required_act,
                "kev_notes":kev_notes,"patch_status":patch_status})
        # KEV entries have a 2-year retention window — MUST pass is_kev=True
        # or default 90d filter silently drops KEV items added >90 days ago.
        items = [i for i in items if is_within_window(i.get("published",""), is_kev=True)]
        with cache_lock: cache["cisa_kev"] = items
        log.info(f"[cisa_kev] ✅ {len(items)} items")
        return items
    except Exception as e: log.error(f"[cisa_kev] Failed: {e}"); return []

def enrich_missing_cvss_from_nvd(advisories:list)->list:
    """Query NVD for CVEs still missing CVSS after dedup. Free API, no key. Max 30/cycle."""
    def _needs_nvd(a):
        if not (a.get("cve") or "").startswith("CVE-"): return False
        if a.get("_nvd_queried"): return False
        # Always enrich if CVSS is completely missing — even if severity is set
        # (many OEM feeds set severity from title keywords but omit CVSS score)
        if not a.get("cvss"): return True
        # Unknown severity — always enrich
        if a.get("severity","Unknown")=="Unknown": return True
        # Has CVSS but severity may be keyword-inflated
        sev = a.get("severity","Unknown")
        cvss = float(a.get("cvss",0))
        if sev=="Critical" and cvss<7.0: return True
        if sev=="High"     and cvss<4.0: return True
        # KEV items hardcoded Critical with no CVSS — enrich to get real score
        if a.get("isKev") and not a.get("cvss"): return True
        return False
    needs=[a for a in advisories if _needs_nvd(a)][:30]
    if not needs: return advisories
    log.info(f"[NVD-ENRICH] Querying {len(needs)} CVEs missing CVSS/severity")
    adv_map={a["cve"]:a for a in advisories if a.get("cve")}
    enriched=0
    for a in needs:
        cve_id=a["cve"]
        try:
            nvd_hdrs={"User-Agent":"Mozilla/5.0 (compatible)"}
            if NVD_API_KEY: nvd_hdrs["apiKey"]=NVD_API_KEY
            r=requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
                headers=nvd_hdrs,timeout=8)
            if r.status_code==429: log.warning("[NVD-ENRICH] Rate limited"); break
            if r.status_code!=200: continue
            vulns=r.json().get("vulnerabilities",[])
            if not vulns: continue
            cve_data=vulns[0].get("cve",{}); metrics=cve_data.get("metrics",{})
            cvss_score=None; severity=None
            for ver in ["cvssMetricV31","cvssMetricV30","cvssMetricV40"]:
                if metrics.get(ver):
                    m=metrics[ver][0].get("cvssData",{})
                    cvss_score=m.get("baseScore"); severity=m.get("baseSeverity","").capitalize(); break
            if not cvss_score and metrics.get("cvssMetricV2"):
                m=metrics["cvssMetricV2"][0].get("cvssData",{}); cvss_score=m.get("baseScore")
                severity="High" if cvss_score and cvss_score>=7 else "Medium" if cvss_score and cvss_score>=4 else "Low"
            tgt=adv_map.get(cve_id)
            if tgt and cvss_score:
                if not tgt.get("cvss"):                                   tgt["cvss"]=cvss_score
                # Fix severity if: (a) currently Unknown, OR (b) NVD score strongly contradicts
                # stored severity (e.g. keyword matched "Critical" from feed text but NVD says 3.7)
                # EXCEPTION: KEV items stay Critical regardless — active exploitation trumps CVSS
                current_sev = tgt.get("severity","Unknown")
                is_kev_item = tgt.get("isKev") or tgt.get("source","") in ("CISA KEV","cisa_kev","vulncheck_kev")
                nvd_sev_correct = (
                    not is_kev_item and (
                        current_sev == "Unknown"
                        or (current_sev == "Critical" and cvss_score < 7.0)
                        or (current_sev == "High"     and cvss_score < 4.0)
                    )
                )
                if nvd_sev_correct and severity:
                    tgt["severity"] = severity
                    if current_sev != "Unknown":
                        tgt["severity_corrected_by_nvd"] = True
                if not tgt.get("cwe"):
                    for w in cve_data.get("weaknesses",[]):
                        for d in w.get("description",[]):
                            if d.get("value","").startswith("CWE-"):
                                tgt["cwe"]=d["value"]; break
                        if tgt.get("cwe"): break
                # Issue 3 fix: store original NVD publication date separately
                nvd_pub = cve_data.get("published","")
                if nvd_pub and not tgt.get("nvd_published"):
                    tgt["nvd_published"] = nvd_pub[:50]
                tgt["_nvd_queried"]=True; enriched+=1
        except Exception as e: log.debug(f"[NVD-ENRICH] {cve_id}: {e}"); continue
        import time as _t; _t.sleep(0.65)
    if enriched: log.info(f"[NVD-ENRICH] ✅ Enriched {enriched}/{len(needs)} CVEs from NVD")
    return advisories

def enrich_with_epss(advisories:list) -> list:
    """
    Enrich advisories with EPSS scores from FIRST.org.
    EPSS = Exploit Prediction Scoring System (0-1 probability score).
    Free, no API key needed. Batches up to 100 CVEs per request.
    """
    cve_ids = list({a["cve"] for a in advisories if a.get("cve") and a["cve"].startswith("CVE-")})
    if not cve_ids:
        return advisories
    epss_map = {}
    # EPSS API allows comma-separated CVE IDs (up to 100 per request)
    BATCH = 100
    for i in range(0, len(cve_ids), BATCH):
        batch = cve_ids[i:i+BATCH]
        try:
            resp = requests.get(
                "https://api.first.org/data/v1/epss",
                params={"cve": ",".join(batch), "limit": BATCH},
                timeout=10,
                headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"}
            )
            if resp.status_code == 200:
                for item in resp.json().get("data", []):
                    cve = item.get("cve","").upper()
                    epss_map[cve] = {
                        "epss":  round(float(item.get("epss",  0)) * 100, 2),   # convert to %
                        "percentile": round(float(item.get("percentile", 0)) * 100, 1),
                        "date":  item.get("date","")
                    }
        except Exception as e:
            log.warning(f"[EPSS] Batch {i//BATCH+1} failed: {e}")

    # Apply EPSS data to advisories
    for a in advisories:
        cve = (a.get("cve","") or "").upper()
        if cve in epss_map:
            a["epss"]       = epss_map[cve]["epss"]
            a["epss_pct"]   = epss_map[cve]["percentile"]
            a["epss_date"]  = epss_map[cve]["date"]
            # Auto-upgrade severity if EPSS is extremely high but severity is unknown
            # 70% EPSS = top ~2% of all CVEs — very strong exploitation signal
            # Only upgrade from Unknown (never override NVD-sourced severity)
            if a["epss"] >= 70 and a.get("severity","Unknown") == "Unknown":
                a["severity"] = "High"
                a["epss_upgraded"] = True
        else:
            a["epss"]     = None
            a["epss_pct"] = None

    enriched = len(epss_map)
    log.info(f"[EPSS] Enriched {enriched}/{len(cve_ids)} CVEs with EPSS scores")
    threading.Thread(target=_update_cve_context_cache,args=(advisories,),daemon=True).start()
    return advisories


def _update_cve_context_cache(advisories:list):
    """Upsert per-CVE EPSS+context to cve_context_cache after every enrichment."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    try:
        rows=[{"cve_id":(a.get("cve") or "").strip(),"epss_score":a.get("epss"),
               "epss_pct":a.get("epss_pct"),"patch_status":a.get("patch_status","unknown"),
               "exploit_count":1 if a.get("source") in ("exploit_db","zdi_published","zdi_upcoming") else 0,
               "updated_at":datetime.now(timezone.utc).isoformat()}
              for a in advisories
              if (a.get("cve") or "").startswith("CVE-") and (a.get("epss") or a.get("cwe"))]
        if not rows: return
        h={**supa_headers(),"Prefer":"resolution=merge-duplicates,return=minimal"}
        for i in range(0,len(rows),100):
            requests.post(f"{SUPABASE_URL}/rest/v1/cve_context_cache",headers=h,json=rows[i:i+100],timeout=10)
        log.debug(f"[CVE_CTX] Upserted {len(rows)} records")
    except Exception as e: log.debug(f"[CVE_CTX] {e}")

def fetch_ghsa() -> list:
    """
    Fetch GitHub Advisory Database (GHSA) — publishes open source CVEs
    same-day, 1–3 days ahead of NVD. Free, no API key.
    Covers npm, PyPI, Go, Maven, Ruby, Rust, Swift, Erlang, Pub, Actions.
    """
    with cache_lock:
        if "ghsa" in cache: return cache["ghsa"]
    try:
        resp = requests.get(
            "https://api.github.com/advisories?per_page=100&type=reviewed&direction=desc&sort=published",
            timeout=15,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                **( {"Authorization": f"Bearer {os.getenv('GITHUB_TOKEN','')}"}
                    if os.getenv("GITHUB_TOKEN") else {} ),
            }
        )
        resp.raise_for_status()
        items = []
        for a in resp.json():
            cve_id    = a.get("cve_id") or ""
            ghsa_id   = a.get("ghsa_id","")
            title     = a.get("summary","") or ghsa_id
            desc      = a.get("description","") or title
            combined  = f"{title} {desc}"
            link      = a.get("html_url") or f"https://github.com/advisories/{ghsa_id}"
            published = a.get("published_at","") or datetime.now(timezone.utc).isoformat()
            sev_map   = {"critical":"Critical","high":"High","moderate":"Medium","low":"Low"}
            severity  = sev_map.get((a.get("severity") or "").lower(), "Unknown")
            cvss_val  = None
            if a.get("cvss") and a["cvss"].get("score"):
                cvss_val = float(a["cvss"]["score"])
                if severity == "Unknown":
                    if cvss_val >= 9: severity = "Critical"
                    elif cvss_val >= 7: severity = "High"
                    elif cvss_val >= 4: severity = "Medium"
                    else: severity = "Low"
            # Affected ecosystems
            ecosystems = list({v.get("package",{}).get("ecosystem","") for v in (a.get("vulnerabilities") or [])})
            products   = [f"{v.get('package',{}).get('ecosystem','')}:{v.get('package',{}).get('name','')}"
                         for v in (a.get("vulnerabilities") or [])[:3]]
            entry_id   = cve_id or ghsa_id
            if not entry_id or not is_within_window(published): continue
            items.append({
                "id": entry_id, "title": title[:300], "summary": desc[:600],
                "description": desc, "link": link, "url": link,
                "published": published, "severity": severity,
                "cvss": cvss_val, "cve": cve_id, "cves": [cve_id] if cve_id else [],
                "zeroDay": False, "source": "ghsa", "vendor": "GitHub Advisory",
                "products": products, "author": "", "tags": ecosystems[:4],
                "isOEM": False, "isNews": False,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "patch_status": "available" if a.get("vulnerabilities") else "unknown",
                "kev_due_date": "", "required_action": "", "kev_notes": "",
                "data_quality": "rich" if (cve_id and cvss_val) else "partial",
            })
        with cache_lock: cache["ghsa"] = items
        log.info(f"[ghsa] ✅ {len(items)} items (GitHub Advisory DB)")
        return items
    except Exception as e:
        log.error(f"[ghsa] Failed: {e}")
        return []


def fetch_osv() -> list:
    """
    Fetch Google OSV.dev — Open Source Vulnerability database.
    Covers 20+ ecosystems including PyPI, npm, Go, Maven, Rust, Debian, Alpine.
    Free, no API key. Same-day publication, structured with fix versions.
    """
    with cache_lock:
        if "osv" in cache: return cache["osv"]
    try:
        # Query recent vulnerabilities modified in last 2 days
        cutoff = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        resp = requests.post(
            "https://api.osv.dev/v1/query",
            json={"package": {}, "page_size": 100},
            timeout=15,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                     "Content-Type": "application/json"}
        )
        # OSV query by recent: use the vulns endpoint
        resp2 = requests.get(
            f"https://api.osv.dev/v1/vulns?modified_since={cutoff}&page_size=100",
            timeout=15,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"}
        )
        data = resp2.json() if resp2.status_code == 200 else resp.json()
        items = []
        for v in (data.get("vulns") or [])[:100]:
            osv_id    = v.get("id","")
            aliases   = v.get("aliases",[])
            cve_id    = next((a for a in aliases if a.startswith("CVE-")), "")
            title     = v.get("summary","") or osv_id
            desc      = v.get("details","") or title
            published = v.get("published","") or v.get("modified","") or datetime.now(timezone.utc).isoformat()
            link      = f"https://osv.dev/vulnerability/{osv_id}"
            ecosystem = v.get("affected",[{}])[0].get("package",{}).get("ecosystem","") if v.get("affected") else ""
            pkg_name  = v.get("affected",[{}])[0].get("package",{}).get("name","") if v.get("affected") else ""
            # Get CVSS from severity list
            severity  = "Unknown"; cvss_val = None
            for sev in (v.get("severity") or []):
                if sev.get("type") == "CVSS_V3":
                    try:
                        score = float(sev.get("score","").split("/")[0]) if "/" not in sev.get("score","") else None
                        if score is None:
                            import re as _re
                            m = _re.search(r'CVSS:3[^/]*/.*?/(\d+\.?\d*)', sev.get("score",""))
                            score = float(m.group(1)) if m else None
                        if score:
                            cvss_val = score
                            if score >= 9: severity = "Critical"
                            elif score >= 7: severity = "High"
                            elif score >= 4: severity = "Medium"
                            else: severity = "Low"
                    except: pass
            entry_id = cve_id or osv_id
            if not entry_id or not is_within_window(published): continue
            items.append({
                "id": entry_id, "title": title[:300], "summary": desc[:600],
                "description": desc, "link": link, "url": link,
                "published": published, "severity": severity,
                "cvss": cvss_val, "cve": cve_id, "cves": [cve_id] if cve_id else [],
                "zeroDay": False, "source": "osv", "vendor": f"OSV/{ecosystem}",
                "products": [f"{ecosystem}:{pkg_name}"] if pkg_name else [],
                "author": "", "tags": [ecosystem] if ecosystem else [],
                "isOEM": False, "isNews": False,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "patch_status": "available" if any(
                    r.get("type","").lower() in ("fix","fixed") for a in (v.get("affected") or [])
                    for r in (a.get("ranges") or [])
                ) else "unknown",
                "kev_due_date": "", "required_action": "", "kev_notes": "",
                "data_quality": "rich" if (cve_id and cvss_val) else "partial",
            })
        with cache_lock: cache["osv"] = items
        log.info(f"[osv] ✅ {len(items)} items (OSV.dev)")
        return items
    except Exception as e:
        log.error(f"[osv] Failed: {e}")
        return []


def fetch_mitre_cve() -> list:
    """
    Fetch MITRE CVE List — publishes CVEs within minutes of reservation.
    Days before NVD. Uses the CVE Program API (free, no key).
    Primary fix for the 24–72h NVD publication lag.
    """
    with cache_lock:
        if "mitre_cve" in cache: return cache["mitre_cve"]
    try:
        # Get CVEs published/updated in last 2 days
        since = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
        resp = requests.get(
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate={since}&resultsPerPage=100",
            timeout=20,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"}
        )
        # Fallback: use MITRE CVE Services API
        if resp.status_code != 200:
            resp = requests.get(
                f"https://cveawg.mitre.org/api/cve?state=PUBLISHED&time_modified.start={since}&page=0&pageSize=100",
                timeout=20,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"}
            )
        items = []
        data = resp.json()
        cve_list = data.get("vulnerabilities", data.get("cveRecords", []))
        for entry in cve_list[:100]:
            cve  = entry.get("cve", entry)
            meta = cve.get("cveMetadata", {})
            cve_id = meta.get("cveId","") or cve.get("id","")
            if not cve_id: continue
            # Parse descriptions
            descs = cve.get("containers",{}).get("cna",{}).get("descriptions",[]) or                     cve.get("descriptions",[])
            desc  = next((d.get("value","") for d in descs if d.get("lang","").startswith("en")), "")
            title = f"{cve_id}" + (f" — {desc[:120]}" if desc else "")
            # Parse CVSS
            metrics = cve.get("containers",{}).get("cna",{}).get("metrics",[]) or                       cve.get("metrics",[])
            cvss_val = None; severity = "Unknown"
            for m in metrics:
                for k in ["cvssV3_1","cvssV3_0","cvssV4_0"]:
                    if m.get(k,{}).get("baseScore"):
                        cvss_val = float(m[k]["baseScore"])
                        severity = m[k].get("baseSeverity","Unknown").capitalize()
                        break
            published = meta.get("datePublished","") or meta.get("dateUpdated","") or                         entry.get("published","") or datetime.now(timezone.utc).isoformat()
            if not is_within_window(published): continue
            link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            items.append({
                "id": cve_id, "title": title[:300], "summary": desc[:600],
                "description": desc, "link": link, "url": link,
                "published": published, "severity": severity or parse_severity(desc),
                "cvss": cvss_val, "cve": cve_id, "cves": [cve_id],
                "zeroDay": is_zero_day(desc), "source": "mitre_cve",
                "vendor": "MITRE CVE", "products": [], "author": "",
                "tags": ["CVE List"], "isOEM": False, "isNews": False,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "patch_status": _infer_patch_status(desc),
                "kev_due_date": "", "required_action": "", "kev_notes": "",
                "data_quality": "rich" if (desc and cvss_val) else "partial",
            })
        with cache_lock: cache["mitre_cve"] = items
        log.info(f"[mitre_cve] ✅ {len(items)} items (MITRE CVE List)")
        return items
    except Exception as e:
        log.error(f"[mitre_cve] Failed: {e}")
        return []


_CVELIST_WINDOW_H   = 6      # look back this far each run (cron runs every 30 min)
_CVELIST_MAX_FILES  = 300    # per run; ~490 new CVEs/day ≈ 125 per 6h window
_cvelist_seen: dict = {}     # cve_id -> unix ts fetched (skip refetch within the window)

def _parse_cve5(d: dict, now_iso: str):
    """One CVE JSON 5 record -> advisory dict (None if unusable)."""
    meta = d.get("cveMetadata", {})
    cna  = d.get("containers", {}).get("cna", {})
    adps = d.get("containers", {}).get("adp", []) or []
    cve_id = meta.get("cveId", "")
    if not cve_id.startswith("CVE-") or meta.get("state") == "REJECTED":
        return None
    descs   = cna.get("descriptions", [])
    desc_en = next((x["value"] for x in descs if x.get("lang", "").startswith("en")), "")
    title   = desc_en[:120] if desc_en else cve_id

    def _first_cvss(metrics):
        for m in metrics or []:
            for k in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
                cv = m.get(k, {})
                if isinstance(cv, dict) and cv.get("baseScore"):
                    return cv["baseScore"], (cv.get("baseSeverity", "") or "").capitalize()
        return None, ""
    # CVSS: vendor (CNA) first, then CISA ADP "vulnrichment" when the vendor gave none
    cvss_score, severity = _first_cvss(cna.get("metrics"))
    for adp in adps:
        if cvss_score: break
        cvss_score, severity = _first_cvss(adp.get("metrics"))
    if cvss_score and severity in ("", "Unknown", "None"):
        severity = _cvss_tier(float(cvss_score))
    severity = severity or "Unknown"

    # CISA ADP SSVC: "Exploitation: active" = exploited in the wild
    exploitation = ""
    for adp in adps:
        for m in adp.get("metrics", []) or []:
            for opt in ((m.get("other") or {}).get("content") or {}).get("options", []) or []:
                if isinstance(opt, dict) and "Exploitation" in opt:
                    exploitation = str(opt["Exploitation"]).lower()
    affected = cna.get("affected", [])
    products = [f"{a.get('vendor','')} {a.get('product','')}".strip() for a in affected[:5] if a.get("product")]
    vendor   = affected[0].get("vendor", "") if affected else ""
    cwe = ""
    for pt in cna.get("problemTypes", []):
        for dx in pt.get("descriptions", []):
            if dx.get("cweId", "").startswith("CWE-"):
                cwe = dx["cweId"]; break
        if cwe: break
    pub = meta.get("datePublished") or meta.get("dateUpdated") or now_iso
    if not is_within_window(pub):
        return None
    tags = ["CVEList"] + (["exploited"] if exploitation == "active" else
                          ["poc-public"] if exploitation == "poc" else [])
    return {
        "id": cve_id, "title": title[:200], "summary": desc_en[:400],
        "description": desc_en[:1000], "cve": cve_id, "cves": [cve_id],
        "link": f"https://www.cve.org/CVERecord?id={cve_id}",
        "url":  f"https://www.cve.org/CVERecord?id={cve_id}",
        "published": pub, "severity": severity, "cvss": cvss_score,
        "zeroDay": exploitation == "active", "exploitation": exploitation or None,
        "source": "cvelist_github",
        "vendor": normalise_vendor(vendor) if vendor else "MITRE",
        "products": products, "author": "", "tags": tags,
        "isOEM": False, "isNews": False, "fetched_at": now_iso,
        "cwe": cwe, "patch_status": _cve5_patch_status(cna, meta.get("assignerShortName", "")),
        "cna": meta.get("assignerShortName", ""),
    }

def _cve5_path(cve_id: str) -> str:
    """CVE-2026-62001 -> cves/2026/62xxx/CVE-2026-62001.json"""
    _, year, num = cve_id.split("-")
    return f"cves/{year}/{num[:-3]}xxx/{cve_id}.json"

def fetch_cvelist_github() -> list:
    """
    New CVEs from CVEProject/cvelistV5 — every CNA (vendor) publishes here first,
    so this also covers vendors with no RSS feed (Adobe, Check Point, Android,
    Schneider, Trellix…). Commit messages list every new CVE ID ("N new CVEs: …"),
    so one API call per run finds them all; previously 8 commits / 80 files per
    run captured only ~30-45% of the ~490 new CVEs a day.
    """
    with cache_lock:
        if "cvelist_github" in cache: return cache["cvelist_github"]
    try:
        gh_headers = {
            "User-Agent":          "SecurityAdvisoryProxy/2.0",
            "Accept":              "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if os.getenv("GITHUB_TOKEN"):
            gh_headers["Authorization"] = f"Bearer {os.getenv('GITHUB_TOKEN')}"
        now = time.time()
        for k in [k for k, ts in _cvelist_seen.items() if now - ts > _CVELIST_WINDOW_H * 3600]:
            _cvelist_seen.pop(k, None)

        since = (datetime.now(timezone.utc) - timedelta(hours=_CVELIST_WINDOW_H)).strftime("%Y-%m-%dT%H:%M:%SZ")
        commits_r = requests.get(
            f"https://api.github.com/repos/CVEProject/cvelistV5/commits?path=cves&since={since}&per_page=100",
            headers=gh_headers, timeout=20)
        if commits_r.status_code == 403:
            log.warning("[cvelist_github] Rate limited — add GITHUB_TOKEN env var")
            return []
        commits_r.raise_for_status()
        new_ids = []
        for c in commits_r.json():
            msg = (c.get("commit") or {}).get("message", "")
            if "new CVEs:" in msg:
                section = msg.split("new CVEs:", 1)[1].split("updated CVEs", 1)[0]
                new_ids += re.findall(r"CVE-\d{4}-\d{4,7}", section)
        todo = [i for i in dict.fromkeys(new_ids) if i not in _cvelist_seen][:_CVELIST_MAX_FILES]
        log.info(f"[cvelist_github] {len(new_ids)} new CVEs in last {_CVELIST_WINDOW_H}h, {len(todo)} to fetch")

        now_iso = datetime.now(timezone.utc).isoformat()
        def _one(cve_id):
            try:
                r = requests.get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/{_cve5_path(cve_id)}",
                                 headers={"User-Agent": "SecurityAdvisoryProxy/2.0"}, timeout=10)
                if r.status_code != 200:
                    return cve_id, None, False
                return cve_id, _parse_cve5(r.json(), now_iso), True
            except Exception as e:
                log.debug(f"[cvelist_github] {cve_id}: {e}")
                return cve_id, None, False
        items = []
        with ThreadPoolExecutor(max_workers=6) as ex:
            for cve_id, adv, ok in ex.map(_one, todo):
                if ok:
                    _cvelist_seen[cve_id] = now      # fetched (even if filtered out) — don't refetch
                if adv:
                    items.append(adv)

        with cache_lock: cache["cvelist_github"] = items
        log.info(f"[cvelist_github] ✅ {len(items)} CVEs ({sum(1 for a in items if a['zeroDay'])} exploited per CISA SSVC)")
        threading.Thread(target=supa_record_feed_metrics,
            args=("cvelist_github",len(items),items,True,"",0),daemon=True).start()
        return items
    except Exception as e:
        log.error(f"[cvelist_github] Failed: {e}")
        threading.Thread(target=supa_record_feed_metrics,
            args=("cvelist_github",0,[],False,str(e)[:200],0),daemon=True).start()
        return []


def fetch_vulncheck_nvd() -> list:
    """
    VulnCheck NVD++ — reliable, high-performance NVD replacement.
    Publishes CVEs 24–72h BEFORE NIST NVD enriches them.
    Includes exploit intel, VulnCheck CPE, ransomware campaign flags.
    Requires free API key: https://vulncheck.com/community
    """
    if not VULNCHECK_API_KEY:
        log.debug("[vulncheck_nvd] No API key set — skipping (set VULNCHECK_API_KEY env var)")
        return []
    with cache_lock:
        if "vulncheck_nvd" in cache: return cache["vulncheck_nvd"]
    try:
        since = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")  # nist-nvd2 needs YYYY-MM-DD
        resp = requests.get(
            "https://api.vulncheck.com/v3/index/nist-nvd2",
            params={"pubStartDate": since, "resultsPerPage": 100},
            headers={
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Authorization": f"Bearer {VULNCHECK_API_KEY}",
            },
            cookies={"token": VULNCHECK_API_KEY},
            timeout=20
        )
        resp.raise_for_status()
        items = []
        for vuln in (resp.json().get("data") or [])[:100]:
            cve_id = vuln.get("id","")
            if not cve_id: continue
            if vuln.get("vulnStatus") == "Rejected" or str((vuln.get("descriptions") or [{}])[0].get("value","")).startswith("Rejected reason"):
                continue     # withdrawn by the CNA

            # Parse descriptions
            descs  = vuln.get("descriptions",[])
            desc   = next((d.get("value","") for d in descs if d.get("lang","").startswith("en")),"")
            title  = f"{cve_id}" + (f" — {desc[:120]}" if desc else "")

            # Parse CVSS (VulnCheck NVD++ has v3.1 + v4.0)
            cvss_val = None; severity = "Unknown"
            for metric_key in ["cvssMetricV31","cvssMetricV40","cvssMetricV30"]:
                metrics = vuln.get("metrics",{}).get(metric_key,[])
                if metrics:
                    score = metrics[0].get("cvssData",{}).get("baseScore")
                    if score:
                        cvss_val = float(score)
                        sev = metrics[0].get("cvssData",{}).get("baseSeverity","")
                        severity = sev.capitalize() if sev else parse_severity(desc)
                        break

            published = vuln.get("published","") or datetime.now(timezone.utc).isoformat()
            if not is_within_window(published): continue

            # VulnCheck-specific exploit intelligence fields
            xdb_entries  = vuln.get("vulncheck_xdb",[])          # exploit PoC repos
            reported_exp = vuln.get("vulncheck_reported_exploitation",[])  # confirmed exploitation
            kev_data     = vuln.get("vulncheck_kev",{})
            ransomware   = kev_data.get("knownRansomwareCampaignUse","Unknown")
            is_exploited = bool(reported_exp) or bool(xdb_entries)
            exploit_refs = [x.get("xdb_url","") for x in xdb_entries[:3]]

            # CPE affected products from vcVulnerableCPEs (VulnCheck enriched)
            cpes = vuln.get("vcVulnerableCPEs",[]) or vuln.get("configurations",[])
            products = list({c.split(":")[4] for c in cpes if isinstance(c,str) and c.startswith("cpe:")})[:5]

            link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            combined = f"{title} {desc}"

            items.append({
                "id":            cve_id,
                "title":         title[:300],
                "summary":       desc[:600],
                "description":   desc,
                "link":          link,
                "url":           link,
                "published":     published,
                "severity":      severity or parse_severity(combined),
                "cvss":          cvss_val,
                "cve":           cve_id,
                "cves":          [cve_id],
                "zeroDay":       is_exploited or is_zero_day(combined),
                "source":        "vulncheck_nvd",
                "vendor":        "VulnCheck NVD++",
                "products":      products,
                "author":        "",
                "tags":          (["ransomware"] if ransomware=="Known" else []) + (["exploit-available"] if xdb_entries else []),
                "isOEM":         True,   # Treated as authoritative
                "isNews":        False,
                "fetched_at":    datetime.now(timezone.utc).isoformat(),
                "patch_status":  _infer_patch_status(combined),
                "kev_due_date":  kev_data.get("dueDate",""),
                "required_action": kev_data.get("requiredAction",""),
                "kev_notes":     f"Ransomware: {ransomware}" + (f" | Exploits: {len(xdb_entries)}" if xdb_entries else ""),
                "exploit_refs":  exploit_refs,
                "data_quality":  "rich" if (desc and cvss_val) else "partial",
            })

        with cache_lock: cache["vulncheck_nvd"] = items
        log.info(f"[vulncheck_nvd] ✅ {len(items)} items (VulnCheck NVD++)")
        return items
    except Exception as e:
        msg = str(e)
        if "402" in msg or "Payment" in msg:
            log.warning("[vulncheck_nvd] 402 Payment Required — free API key needed: https://vulncheck.com/community")
        elif "400" in msg:
            log.warning(f"[vulncheck_nvd] 400 Bad Request — check API params: {e}")
        else:
            log.error(f"[vulncheck_nvd] Failed: {e}")
        return []


def fetch_vulncheck_kev() -> list:
    """
    VulnCheck KEV — superset of CISA KEV with exploit intelligence.
    Includes: known ransomware campaigns, exploit PoC links, exploitation reports.
    All items are confirmed exploited in the wild.
    Requires same free API key as vulncheck_nvd.
    """
    if not VULNCHECK_API_KEY:
        log.debug("[vulncheck_kev] No API key set — skipping")
        return []
    with cache_lock:
        if "vulncheck_kev" in cache: return cache["vulncheck_kev"]
    try:
        resp = requests.get(
            "https://api.vulncheck.com/v3/index/vulncheck-kev",
            params={"limit": 100},
            headers={
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Authorization": f"Bearer {VULNCHECK_API_KEY}",
            },
            cookies={"token": VULNCHECK_API_KEY},
            timeout=20
        )
        resp.raise_for_status()
        items = []
        now_iso = datetime.now(timezone.utc).isoformat()
        for v in (resp.json().get("data") or [])[:100]:
            cve_ids = v.get("cve",[])
            cve_id  = cve_ids[0] if cve_ids else ""
            if not cve_id: continue
            title      = f"{cve_id} — {v.get('vulnerabilityName','')}"
            summary    = (f"{v.get('shortDescription','')} | Vendor: {v.get('vendorProject','')} | "
                         f"Product: {v.get('product','')} | Action: {v.get('required_action','')}")
            published  = v.get("dateAdded", now_iso)
            if not is_within_window(published): continue

            ransomware = v.get("knownRansomwareCampaignUse","Unknown")
            xdb        = v.get("vulncheck_xdb",[])
            reported   = v.get("vulncheck_reported_exploitation",[])
            due_date   = v.get("dueDate","")

            items.append({
                "id":            cve_id,
                "title":         title[:300],
                "summary":       summary[:600],
                "description":   summary,
                "link":          f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "url":           f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "published":     published,
                "severity":      "Critical",
                "cvss":          None,
                "cve":           cve_id,
                "cves":          cve_ids,
                "zeroDay":       True,
                "source":        "vulncheck_kev",
                "vendor":        "VulnCheck KEV",
                "products":      [v.get("product","")],
                "author":        "",
                "tags":          ["KEV","vulncheck"] + (["ransomware"] if ransomware=="Known" else []),
                "isOEM":         True,
                "isNews":        False,
                "fetched_at":    now_iso,
                "patch_status":  "available" if v.get("required_action","") else "unknown",
                "kev_due_date":  due_date,
                "required_action": v.get("required_action",""),
                "kev_notes":     (f"Ransomware: {ransomware}" +
                                  (f" | {len(xdb)} exploit PoC(s)" if xdb else "") +
                                  (f" | {len(reported)} exploitation report(s)" if reported else "")),
                "exploit_refs":  [x.get("xdb_url","") for x in xdb[:3]],
                "data_quality":  "rich",
            })

        with cache_lock: cache["vulncheck_kev"] = items
        log.info(f"[vulncheck_kev] ✅ {len(items)} items (VulnCheck KEV)")
        return items
    except Exception as e:
        msg = str(e)
        if "402" in msg or "Payment" in msg:
            log.warning("[vulncheck_kev] 402 Payment Required — free API key needed: https://vulncheck.com/community")
        elif "400" in msg:
            log.warning(f"[vulncheck_kev] 400 Bad Request — check API params: {msg}")
        else:
            log.error(f"[vulncheck_kev] Failed: {e}")
        return []


def enrich_with_vulncheck(advisories: list) -> list:
    """
    Backfill enrichment: for CVEs already in the feed that are missing CVSS,
    exploit data, or ransomware flags — query VulnCheck to fill the gaps.
    Runs after EPSS enrichment. Batches CVEs that need enrichment only.
    """
    if not VULNCHECK_API_KEY:
        return advisories

    # Only enrich CVEs that are missing CVSS or have Unknown severity
    needs_enrichment = [
        a for a in advisories
        if (a.get("cve") or "").startswith("CVE-")
        and (not a.get("cvss") or a.get("severity") == "Unknown")
        and a.get("source") not in ("vulncheck_nvd","vulncheck_kev")
    ]
    if not needs_enrichment:
        return advisories

    # Limit to top 50 by severity priority to stay within rate limits
    needs_enrichment = needs_enrichment[:50]
    vc_map = {}

    for a in needs_enrichment:
        cve_id = a["cve"]
        try:
            r = requests.get(
                f"https://api.vulncheck.com/v3/index/nist-nvd2",
                params={"cve": cve_id},
                headers={
                    "Accept": "application/json",
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                    "Authorization": f"Bearer {VULNCHECK_API_KEY}",
                },
                cookies={"token": VULNCHECK_API_KEY},
                timeout=8
            )
            if r.status_code == 200:
                data = (r.json().get("data") or [{}])[0]
                cvss_val = None; severity = None
                for mk in ["cvssMetricV31","cvssMetricV40","cvssMetricV30"]:
                    metrics = data.get("metrics",{}).get(mk,[])
                    if metrics:
                        score = metrics[0].get("cvssData",{}).get("baseScore")
                        if score:
                            cvss_val = float(score)
                            sev = metrics[0].get("cvssData",{}).get("baseSeverity","")
                            severity = sev.capitalize() if sev else None
                            break
                vc_map[cve_id] = {
                    "cvss": cvss_val,
                    "severity": severity,
                    "xdb": data.get("vulncheck_xdb",[]),
                    "reported": data.get("vulncheck_reported_exploitation",[]),
                    "ransomware": data.get("vulncheck_kev",{}).get("knownRansomwareCampaignUse",""),
                }
        except Exception as e:
            log.debug(f"[VulnCheck enrich] {cve_id}: {e}")
            continue

    # Apply enrichment
    enriched_count = 0
    for a in advisories:
        cve = a.get("cve","")
        if cve in vc_map:
            vc = vc_map[cve]
            if vc["cvss"] and not a.get("cvss"):
                a["cvss"] = vc["cvss"]
                enriched_count += 1
            if vc["severity"] and a.get("severity") == "Unknown":
                a["severity"] = vc["severity"]
            if vc["xdb"] and not a.get("zeroDay"):
                a["zeroDay"] = True
                a["kev_notes"] = (a.get("kev_notes","") + f" | {len(vc['xdb'])} exploit PoC(s)").strip(" |")
            if vc["ransomware"] == "Known":
                a["tags"] = list(set((a.get("tags") or []) + ["ransomware"]))
                a["kev_notes"] = (a.get("kev_notes","") + " | Ransomware campaign known").strip(" |")

    if enriched_count:
        log.info(f"[VulnCheck enrich] Backfilled {enriched_count} CVEs with CVSS/exploit data")
    return advisories


# ─── RECONCILE (runs after enrichment and on every cache load) ───────────────
# VulDB (and some aggregators) put structured metadata in RSS categories, which
# extract_products() turns into products like "Risk: critical", "Remote: Yes".
_PRODUCT_META_KEYS = {"vendor", "product", "risk", "physical", "local", "remote",
                      "exploit", "countermeasures", "countermeasure", "cvss", "cve", "vuldb",
                      "type"}   # "Type: Cloud Software" is a VulDB category, not a product
_KEV_SOURCES = ("CISA KEV", "cisa_kev", "vulncheck_kev")
# VulDB's RSS risk scale is problematic / critical / very critical — its "critical" is a
# mid tier, not CVSS Critical. Mapped conservatively: VulDB alone never yields Critical;
# NVD CVSS (when it arrives) decides.
_SOURCE_RISK_SEV = {"problematic": "Low", "critical": "Medium", "very critical": "High"}

def _cvss_tier(score: float) -> str:
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"

# ─── TITLE CLEAN-UP ──────────────────────────────────────────────────────────
# Many feeds (CVE List, VulnCheck, GHSA) have no title, so the first ~120 chars of
# the description were used. Rewrite only those as "Product — Vulnerability type".
_VULN_TYPES = [   # specific class first, impact (RCE) after injections
    (r"php object injection", "PHP Object Injection"),
    (r"sql injection", "SQL Injection"),
    (r"(os )?command injection", "Command Injection"),
    (r"deserializ", "Insecure Deserialization"),
    (r"(remote|arbitrary) code execution|\bcode execution\b|\brce\b", "Remote Code Execution"),
    (r"authentication bypass|bypass(es)? authentication", "Authentication Bypass"),
    (r"privilege escalation|elevation of privilege|escalate privileges", "Privilege Escalation"),
    (r"server[- ]side request forgery|\bssrf\b", "SSRF"),
    (r"path traversal|directory traversal", "Path Traversal"),
    (r"arbitrary file (upload|deletion|read)|unrestricted (file )?upload", "Arbitrary File Upload/Access"),
    (r"(local|remote) file inclusion", "File Inclusion"),
    (r"xml external entit|\bxxe\b", "XXE"),
    (r"cross[- ]site scripting|\bxss\b", "Cross-Site Scripting"),
    (r"cross[- ]site request forgery|\bcsrf\b", "CSRF"),
    (r"missing authori[sz]ation|(incorrect|improper) authori[sz]ation|authori[sz]ation bypass|unauthori[sz]ed (modification|access|loss)", "Missing Authorization"),
    (r"use[- ]after[- ]free", "Use-After-Free"),
    (r"out[- ]of[- ]bounds (write|read)", "Out-of-Bounds Access"),
    (r"(heap|stack|buffer)[- ](based )?(buffer )?overflow", "Buffer Overflow"),
    (r"integer overflow", "Integer Overflow"),
    (r"open redirect", "Open Redirect"),
    (r"race condition", "Race Condition"),
    (r"null pointer dereference", "NULL Pointer Dereference"),
    (r"information (disclosure|exposure)|sensitive information|information leak", "Information Disclosure"),
    (r"denial[- ]of[- ]service|\bdos\b", "Denial of Service"),
    (r"memory leak", "Memory Leak"),
    (r"external control of file name or path", "Path Manipulation"),
    (r"uncontrolled resource consumption|resource exhaustion", "Resource Exhaustion"),
    # Vendor phrasings (Apple: "A <type> issue was addressed…", NVD-style CWE names)
    (r"memory corruption", "Memory Corruption"),
    (r"type confusion", "Type Confusion"),
    (r"link[- ]following|symlink", "Link Following"),
    (r"uninitiali[sz]ed (process )?memory|uninitiali[sz]ed", "Uninitialized Memory"),
    (r"hard[- ]coded (credential|password|key)", "Hard-coded Credentials"),
    (r"missing encryption|cleartext (storage|transmission)", "Missing Encryption"),
    (r"improper neutrali[sz]ation|incomplete filtering|injection", "Injection"),
    (r"improper (input )?validation|input validation", "Improper Input Validation"),
    (r"authori[sz]ation (handling|check|issue|flaw)|permissions? issue|access control|improper access", "Access Control Flaw"),
    (r"logic issue|logic error|business logic", "Logic Flaw"),
    (r"improper certificate validation|certificate validation", "Certificate Validation"),
    (r"(weak|broken|risky) (crypt|cipher|hash)|cryptographic issue", "Weak Cryptography"),
]
_VULN_TYPE_RX = [(re.compile(p, re.I), name) for p, name in _VULN_TYPES]
# Always-verbose openings, regardless of length
_SENTENCE_RX = re.compile(r"^(A|An) (vulnerability|issue|flaw|weakness)\b|^The .{2,90}? (is|are) vulnerable|^In [A-Z0-9]|^Vulnerability in the |^.{3,60}? (is|are) affected by an? ", re.I)
_LINUX_RX  = re.compile(r"^In the Linux kernel, the following vulnerability has been resolved:\s*(.+)", re.I | re.S)
_ORACLE_RX = re.compile(r"^Vulnerability in the (.+?) product of .+? \(component: ([^)]+)\)", re.I)
_AFFECTED_RX = re.compile(r"^(.{3,60}?) (?:versions? .{1,60}? )?(?:is|are) affected by an? ", re.I)
_DESC_TITLED_SOURCES = {"cvelist_github", "mitre_cve", "vulncheck_nvd", "osv"}   # not ghsa: its summaries are real titles
_CVE_PREFIX_RX = re.compile(r"^\s*CVE-\d{4}-\d{4,7}\s*[|:—–-]\s*")

def _short_title(a: dict):
    """Return a cleaner title, or None to keep the current one. Idempotent."""
    t = (a.get("title") or "").strip()
    if not t or a.get("isNews"):
        return None
    # 1. Leading "CVE-… |" / "CVE-… —" — the card already shows the ID
    stripped = _CVE_PREFIX_RX.sub("", t)
    if stripped != t and len(stripped) > 10:
        t = stripped[0].upper() + stripped[1:]
    # 2. Description used as a title → "Product — Vulnerability type"
    if _SENTENCE_RX.search(t) or (len(t) > 90 and (a.get("source") in _DESC_TITLED_SOURCES or str(a.get("source", "")).startswith("oem_"))):
        text = f"{a.get('title_raw') or a.get('title') or ''} {a.get('summary') or ''}"
        src_text = a.get("title_raw") or a.get("title") or ""
        # summary keeps 400 chars; the stored title is the description cut at 120
        lk = _LINUX_RX.search(a.get("summary") or "") or _LINUX_RX.search(src_text)
        if lk:      # "In the Linux kernel, … resolved: wifi: iwlwifi: guard against …"
            sub = " ".join(lk.group(1).strip().splitlines()[0].split())   # commit subject line only
            sub = sub if len(sub) <= 70 else sub[:70].rsplit(" ", 1)[0] + "…"
            return f"Linux kernel — {sub}"
        orc = _ORACLE_RX.search(src_text)
        if orc:     # "Vulnerability in the Oracle VM VirtualBox product of … (component: Core)"
            return f"{orc.group(1).strip()} — {orc.group(2).strip()} component"
        vtype = next((name for rx, name in _VULN_TYPE_RX if rx.search(text)), None)
        m = re.search(r"The (.{2,60}?) (plugin|theme) for WordPress", text)
        af = _AFFECTED_RX.search(src_text)
        if m:
            product = f"{m.group(1).strip()} (WordPress {m.group(2)})"
        elif af:      # "Adobe Commerce is affected by an Incorrect Authorization vulnerability"
            product = af.group(1).strip()
        else:
            p = next((str(x) for x in (a.get("products") or []) if x and "n/a" not in str(x).lower()), "")
            words = p.split()
            half = len(words) // 2      # "Gravity Forms Gravity Forms" -> "Gravity Forms"
            if half and words[:half] == words[half:half * 2]:
                p = " ".join(words[:half])
            vend = (a.get("vendor") or "").strip()
            if vend and p.lower().startswith(vend.lower() + " "):
                rest = p[len(vend) + 1:]   # "ProFTPD Project ProFTPD" -> "ProFTPD"
                if rest.split() and rest.split()[0].lower() in vend.lower().split():
                    p = rest
            product = p or (a.get("vendor") if a.get("vendor") not in (None, "", "MITRE", a.get("source")) else "")
        if vtype and product:
            unauth = " (unauthenticated)" if re.search(r"\bunauthenticated\b", text, re.I) else ""
            return f"{product[:60]} — {vtype}{unauth}"
        if len(t) > 90:      # can't classify: cut at a word boundary
            return t[:85].rsplit(" ", 1)[0].rstrip(",;:.") + "…"   # <=86 chars: stable on re-run
    return t if t != (a.get("title") or "").strip() else None


def reconcile_advisory(a: dict) -> dict:
    """Make fields consistent. Idempotent — safe on fresh and stored rows."""
    # 0. Legacy field name on stored rows: duplicate_cve meant "merged", not "is a duplicate"
    if "duplicate_cve" in a:
        a.setdefault("merged", bool(a.pop("duplicate_cve")))

    # 1. Split "Key: Value" metadata out of products
    meta, clean = {}, []
    for p in (a.get("products") or []):
        p = str(p).strip()
        m = re.match(r"^([A-Za-z ]{2,20}):\s*(.*)$", p)
        if m and m.group(1).strip().lower() in _PRODUCT_META_KEYS:
            meta[m.group(1).strip().lower()] = m.group(2).strip()
            continue
        if p and p.upper() != "CVE":
            clean.append(p)
    if meta:
        if meta.get("product"):
            name = f"{meta.get('vendor', '')} {meta['product']}".strip()
            if name not in clean:
                clean.insert(0, name)
        a["products"] = clean
        if meta.get("risk"):
            a["source_risk"] = meta["risk"].lower()
        cm = meta.get("countermeasures") or meta.get("countermeasure")
        if cm:
            a["countermeasure"] = cm
        # source id ("vuldb") was standing in for the vendor
        if meta.get("vendor") and (a.get("vendor") or "").lower() in ("", (a.get("source") or "").lower()):
            a["vendor"] = normalise_vendor(meta["vendor"])
    elif a.get("products") and len(clean) != len(a["products"]):
        a["products"] = clean

    # 1b. "installations of Linux Kernel KSMBD" (ZDI boilerplate) -> "Linux Kernel KSMBD"
    if a.get("products"):
        a["products"] = [re.sub(r"^(?:the\s+)?(?:affected\s+)?installations?\s+of\s+", "", str(p), flags=re.I) for p in a["products"]]

    # 2. Patch status from structured hints (only when nothing better is known)
    if (a.get("patch_status") or "unknown") == "unknown":
        cm = (a.get("countermeasure") or "").lower()
        if "upgrade" in cm or "patch" in cm:
            a["patch_status"], a["patch_status_source"] = "available", "countermeasure"
        elif "workaround" in cm:
            a["patch_status"], a["patch_status_source"] = "workaround", "countermeasure"
        elif (a.get("vendor") or "").lower().startswith("oracle") and \
                a.get("source") in ("cvelist_github", "mitre_cve", "vulncheck_nvd"):
            # Oracle publishes CVEs only in its Critical Patch Update / Security Alerts,
            # which ship the fix at the same time.
            a["patch_status"], a["patch_status_source"] = "available", "oracle_cpu"

    # 3. CISA SSVC exploitation (stored field) -> tags / zero-day, also for old rows
    expl = a.get("exploitation")
    if expl in ("active", "poc"):
        tag = "exploited" if expl == "active" else "poc-public"
        tags = list(a.get("tags") or [])
        if tag not in tags:
            a["tags"] = tags + [tag]
        if expl == "active":
            a["zeroDay"] = True

    # 4. Title: description-as-title -> "Product — Vulnerability type"; original kept
    nt = _short_title(a)
    if nt:
        a.setdefault("title_raw", a.get("title"))
        a["title"] = nt

    # 4b. EPSS indicator: a null score is never silent — scored / pending (FIRST lags new CVEs
    #     by a few days) / not_scored (older, still none) / n/a (no CVE id)
    if a.get("epss") not in (None, ""):
        a["epss_status"] = "scored"
    elif not str(a.get("cve") or "").upper().startswith("CVE-"):
        a["epss_status"] = "n/a"
    else:
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(str(a.get("published")).replace("Z", "+00:00"))).days
        except (TypeError, ValueError):
            age = None
        a["epss_status"] = "pending" if age is None or age < 7 else "not_scored"

    # 4a. CISA alert roll-ups: every CVE in "CISA Adds N Known Exploited Vulnerabilities" carried the
    #     same headline as its title
    if a.get("source") == "cisa_alerts" and re.match(r"^CISA Adds .* to Catalog", str(a.get("title") or ""), re.I)             and str(a.get("cve") or "").startswith("CVE-"):
        a.setdefault("title_raw", a["title"])
        a["title"] = f"{a['cve']} — Known Exploited Vulnerability (CISA alert)"

    # 4c. ZDI publishes its own CVSS in the text ("The ZDI has assigned a CVSS rating of 7.8")
    if a.get("cvss") in (None, "") and str(a.get("source") or "").startswith("zdi_"):
        m = re.search(r"CVSS (?:rating|score) of (\d{1,2}(?:\.\d)?)", f"{a.get('summary') or ''} {a.get('description') or ''}")
        if m and 0 < float(m.group(1)) <= 10:
            a["cvss"] = float(m.group(1))

    # 5. Severity: CVSS decides when present (KEV stays Critical — active exploitation)
    if "severity_label" in a:   # legacy name — easy to mistake for the real severity
        a.setdefault("source_severity", a.pop("severity_label"))
    sev = a.get("severity") or "Unknown"
    is_kev = bool(a.get("isKev")) or a.get("source") in _KEV_SOURCES or "KEV" in (a.get("tags") or [])
    try:
        score = float(a["cvss"]) if a.get("cvss") not in (None, "") else None
    except (TypeError, ValueError):
        score = None
    if score is not None and 0 < score <= 10:
        tier = _cvss_tier(score)
        if is_kev:      # actively exploited: always Critical, whatever the base score
            tier = "Critical"
        if tier != sev:
            a.setdefault("source_severity", sev)
            a["severity"] = tier
    elif a.get("source_risk") in _SOURCE_RISK_SEV and a.get("source") == "vuldb" and not is_kev:
        # No CVSS yet: VulDB's own risk rating beats keyword guessing on the text
        rs = _SOURCE_RISK_SEV[a["source_risk"]]
        if rs != sev:
            a.setdefault("source_severity", sev)
            a["severity"] = rs
    if is_kev and a.get("severity") != "Critical":      # also when there is no CVSS yet
        a.setdefault("source_severity", a.get("severity") or "Unknown")
        a["severity"] = "Critical"
    return a


def _cve5_patch_status(cna: dict, assigner: str) -> str:
    """Patch status from a CVE JSON 5 record: patch-tagged reference, a fixed
    version (lessThan / unaffected), solution text, or an Oracle CPU CNA."""
    if any("patch" in (t or "").lower() for r in cna.get("references", []) for t in r.get("tags", [])):
        return "available"
    for af in cna.get("affected", []):
        for v in af.get("versions", []):
            if v.get("status") == "affected" and v.get("lessThan") and v.get("lessThan") not in ("*", "n/a"):
                return "available"
            if v.get("status") == "unaffected" and v.get("version") not in (None, "", "0", "n/a"):
                return "available"
            if any(c.get("status") == "unaffected" for c in v.get("changes", [])):
                return "available"
    sol = " ".join(s.get("value", "") for s in cna.get("solutions", []))
    if sol:
        ps = _infer_patch_status(sol)
        if ps != "unknown":
            return ps
    if (assigner or "").lower() == "oracle":
        return "available"
    return "unknown"


def _release_memory():
    """gc + glibc malloc_trim: hand freed heap back to the OS so RSS falls after big phases."""
    import gc, ctypes
    gc.collect()
    try: ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception: pass  # non-glibc (Windows/macOS/Alpine) — gc alone

# ─── OEM (CNA) READERS ───────────────────────────────────────────────────────
# CNX-stack vendors with no working direct feed. Each is a CVE Numbering Authority,
# so it authors its own CVE records; NVD returns exactly those via sourceIdentifier.
# That is the vendor's own statement (its CVSS, its advisory link), not a third party.
OEM_CNA_SOURCES = {
    # key:              (vendor,       NVD sourceIdentifier,                   product filter)
    "oem_vmware":      ("VMware",      "security@vmware.com",                   None),
    "oem_citrix":      ("Citrix",      "secure@citrix.com",                     None),
    "oem_netapp":      ("NetApp",      "security-alert@netapp.com",             None),
    "oem_sap":         ("SAP",         "cna@sap.com",                           None),
    "oem_adobe":       ("Adobe",       "psirt@adobe.com",                       None),
    # Apache is CNA for ~350 projects — keep only what's in the CNX stack
    "oem_apache":      ("Apache",      "security@apache.org",                   r"\blog4j\b|\btomcat\b|\bstruts\b|http server|\bhttpd\b"),
    "oem_arista":      ("Arista",      "psirt@arista.com",                      None),
    "oem_brocade":     ("Brocade",     "sirt@brocade.com",                      None),
    "oem_zscaler":     ("Zscaler",     "cve@zscaler.com",                       None),
    "oem_netskope":    ("Netskope",    "psirt@netskope.com",                    None),
    "oem_crowdstrike": ("CrowdStrike", "13ddcd98-6f4a-40a8-8e24-29ca0aee4661",  None),
    "oem_avaya":       ("Avaya",       "securityalerts@avaya.com",              None),
}
# Vendor web domains — fallback advisory link when NVD hasn't tagged "Vendor Advisory" yet
_OEM_DOMAINS = {"VMware": ("broadcom.com", "vmware.com"), "Citrix": ("citrix.com", "cloud.com"),
                "NetApp": ("netapp.com",), "SAP": ("sap.com",), "Adobe": ("adobe.com",),
                "Apache": ("apache.org",), "Arista": ("arista.com",), "Brocade": ("broadcom.com", "brocade.com", "ruckus"),
                "Zscaler": ("zscaler.com",), "Netskope": ("netskope.com",), "CrowdStrike": ("crowdstrike.com",),
                "Avaya": ("avaya.com",)}
_OEM_CNA_WINDOW_D = 90           # matches default retention
_OEM_CNA_TTL      = 12 * 3600    # vendors publish weekly/monthly; NVD is rate limited
_oem_cna_cache: dict = {}        # key -> (fetched_unix_ts, items)
_nvd_lock = threading.Lock()
_nvd_last = [0.0]

def _nvd_get(params: dict):
    """NVD CVE API, paced to the public limit (5 req/30s; 50 with NVD_API_KEY)."""
    gap = 0.7 if NVD_API_KEY else 6.5
    with _nvd_lock:
        wait = _nvd_last[0] + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        hdrs = {"User-Agent": "SecurityAdvisoryProxy/2.0"}
        if NVD_API_KEY:
            hdrs["apiKey"] = NVD_API_KEY
        try:
            return requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                params=params, headers=hdrs, timeout=30)
        finally:
            _nvd_last[0] = time.time()

def _parse_nvd_cve(c: dict, key: str, vendor: str, sid: str, prod_rx):
    cid  = c.get("id", "")
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    if c.get("vulnStatus") == "Rejected" or desc.startswith("Rejected reason"):
        return None          # withdrawn by the CNA ("issued in error")
    products = []
    for cfg in c.get("configurations", []):
        for node in cfg.get("nodes", []):
            for mt in node.get("cpeMatch", []):
                parts = (mt.get("criteria") or "").split(":")
                if len(parts) > 4 and mt.get("vulnerable"):
                    prod = parts[4].replace('_', ' ')
                    prod = prod.title() if prod.islower() else prod   # CPE names are lowercase
                    name = f"{vendor} {prod}".strip()
                    if name not in products:
                        products.append(name)
    if not products:   # not yet analysed by NVD (no CPEs): vendor name + following capitalised words
        m = re.search(rf"\b{re.escape(vendor)}\s+((?:[A-Z0-9][\w./+-]*\s?){{1,5}})", desc)
        if m:
            products = [f"{vendor} {m.group(1).strip()}"]
    if not products:   # description opens with the product: "StorageGRID (formerly …) versions 11.3 and higher allow…"
        m = re.match(r"^([A-Z][\w.+-]*(?: [\w.+/-]+| \([^)]{1,40}\)){0,5}?)\s+(?:versions?|before|prior to|through|allows?|is|are|has|contains)\b", desc)
        if m and m.group(1).split()[0].lower() not in ("a", "an", "the", "in", "vulnerability", "this", "multiple", "some"):
            products = [m.group(1).strip()[:70]]
    if prod_rx and not re.search(prod_rx, f"{desc} {' '.join(products)}", re.I):
        return None
    # CVSS: the vendor's own score first, then NVD's Primary
    m = c.get("metrics", {})
    cands = [x for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40") for x in m.get(k, [])]
    pick = (next((x for x in cands if x.get("source") == sid), None)
            or next((x for x in cands if x.get("type") == "Primary"), None)
            or (cands[0] if cands else None))
    score = pick["cvssData"].get("baseScore") if pick else None
    sev = ((pick["cvssData"].get("baseSeverity") or "").capitalize() if pick else "") or (
          _cvss_tier(float(score)) if score else "Unknown")
    refs  = c.get("references", [])
    tags  = {t for r in refs for t in (r.get("tags") or [])}
    vlink = (next((r["url"] for r in refs if "Vendor Advisory" in (r.get("tags") or [])), None)
             or next((r["url"] for r in refs if any(d in (r.get("url") or "").lower()
                                                    for d in _OEM_DOMAINS.get(vendor, ()))), None))
    patch = ("available" if "Patch" in tags else "workaround" if "Mitigation" in tags
             else _infer_patch_status(desc))
    cwe = next((d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                if str(d.get("value", "")).startswith("CWE-")), "")
    published = c.get("published", "")
    if published and not published.endswith("Z") and "+" not in published:
        published += "Z"
    is_kev = bool(c.get("cisaExploitAdd"))
    return {
        "id": cid, "cve": cid, "cves": [cid],
        "title": (desc[:120] if desc else cid), "summary": desc[:400], "description": desc[:1000],
        "link": vlink or f"https://nvd.nist.gov/vuln/detail/{cid}",
        "url":  vlink or f"https://nvd.nist.gov/vuln/detail/{cid}",
        "published": published, "severity": sev, "cvss": score,
        "zeroDay": is_kev, "isKev": is_kev or None,
        "kev_due_date": c.get("cisaActionDue", ""), "required_action": c.get("cisaRequiredAction", ""),
        "source": key, "vendor": vendor, "products": products[:5], "author": "",
        "tags": ["OEM-CNA"] + (["KEV"] if is_kev else []),
        "isOEM": True, "isNews": False, "cwe": cwe, "patch_status": patch,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }

def fetch_oem_cna_all(keys) -> list:
    """Sequential (NVD pacing) — one background task for every OEM key; health per vendor."""
    end   = datetime.now(timezone.utc)
    start = end - timedelta(days=_OEM_CNA_WINDOW_D)
    fmt   = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    items = []
    for key in keys:
        vendor, sid, prod_rx = OEM_CNA_SOURCES[key]
        hit = _oem_cna_cache.get(key)
        if hit and time.time() - hit[0] < _OEM_CNA_TTL:
            items += hit[1]
            continue
        got, ok, err, idx = [], True, "", 0
        while True:
            try:
                r = _nvd_get({"sourceIdentifier": sid, "pubStartDate": fmt(start), "pubEndDate": fmt(end),
                              "resultsPerPage": 2000, "startIndex": idx})
                if r.status_code != 200:
                    ok, err = False, f"NVD HTTP {r.status_code}"; break
                d = r.json()
                for v in d.get("vulnerabilities", []):
                    a = _parse_nvd_cve(v.get("cve", {}), key, vendor, sid, prod_rx)
                    if a and is_within_window(a["published"]):
                        got.append(a)
                idx += d.get("resultsPerPage", 0) or 2000
                if idx >= d.get("totalResults", 0):
                    break
            except Exception as e:
                ok, err = False, str(e); break
        if ok:
            _oem_cna_cache[key] = (time.time(), got)
            _note_feed(key, True, count=len(got))
            log.info(f"[{key}] ✅ {len(got)} vendor-authored CVEs (NVD sourceIdentifier={sid})")
        else:
            _note_feed(key, False, err)
            log.warning(f"[{key}] {err}")
            if hit:
                got = hit[1]        # keep last good result rather than dropping the vendor
        items += got
    return items


def fetch_all_advisories() -> list:
    results = []; futures = {}
    # Load source enabled/disabled config from Supabase (cached 5 min)
    # This makes enable/disable state shared across all browsers/users
    src_cfg    = supa_get_source_config()  # {source_id: bool}
    skip_count = 0
    # 8 not 25: each in-flight feed holds its raw body + feedparser tree; 25 at once
    # pushed the 512 MB free instance over its limit (OOM-killed mid-refresh).
    with ThreadPoolExecutor(max_workers=8) as executor:
        oem_keys = []
        for key, url in TRUSTED_FEEDS.items():
            # Respect per-source enabled/disabled state from Supabase
            # If not in config at all, default to enabled (True)
            if src_cfg.get(key, True) is False:
                log.debug(f"[FETCH] Skipping disabled source: {key}")
                skip_count += 1
                continue
            if key.startswith("oem_"):   oem_keys.append(key); continue
            if key == "cisa_kev":        futures[executor.submit(fetch_cisa_kev)] = key
            elif key == "ghsa":           futures[executor.submit(fetch_ghsa)] = key
            elif key == "osv":            futures[executor.submit(fetch_osv)] = key
            elif key == "mitre_cve":      futures[executor.submit(fetch_mitre_cve)] = key
            elif key == "cvelist_github": futures[executor.submit(fetch_cvelist_github)] = key
            elif key == "vulncheck_nvd":  futures[executor.submit(fetch_vulncheck_nvd)] = key
            elif key == "vulncheck_kev":  futures[executor.submit(fetch_vulncheck_kev)] = key
            else:                         futures[executor.submit(fetch_rss, key, url)] = key
        if oem_keys:   # health is recorded per vendor inside the reader
            futures[executor.submit(fetch_oem_cna_all, oem_keys)] = "__oem_cna__"
        for future in as_completed(futures):
            key = futures[future]
            api_feed = key in _SPECIAL_READER_FEEDS
            try:
                got = future.result()
                results.extend(got)
                if api_feed:
                    _note_feed(key, True, count=len(got))
            except Exception as e:
                log.error(f"Thread error: {e}")
                if api_feed:
                    _note_feed(key, False, str(e))
    if skip_count: log.info(f"[FETCH] Skipped {skip_count} disabled sources")
    _release_memory()  # drop feed bodies/parse trees before enrichment

    # ── Sort BEFORE dedupe so OEM entries always win the dedup race ──
    sev_order = {"Critical":0,"High":1,"Medium":2,"Low":3,"Unknown":4}
    results.sort(key=lambda a: (
        0 if a.get("isOEM") else 1,                            # OEM first
        sev_order.get(a.get("severity","Unknown"),4),
        not a.get("zeroDay",False),
        -(datetime.fromisoformat(a["published"].replace("Z","+00:00")).timestamp() if a.get("published") else 0),
    ))

    results = dedupe_and_enrich(results)
    # Enrich with EPSS scores (non-blocking — best effort)
    try:
        results = enrich_with_epss(results)
    except Exception as e:
        log.warning(f"[EPSS] Enrichment failed (non-fatal): {e}")
    # NVD enrichment: fill CVSS + CWE gaps for remaining Unknown-severity CVEs
    try:
        results = enrich_missing_cvss_from_nvd(results)
    except Exception as e:
        log.warning(f"[NVD-ENRICH] Failed (non-fatal): {e}")
    # Enrich with VulnCheck — backfill missing CVSS + exploit intel
    try:
        results = enrich_with_vulncheck(results)
    except Exception as e:
        log.warning(f"[VulnCheck] Enrichment failed (non-fatal): {e}")
    # Final CNX Stack pass — re-run after enrichment fills in vendor/product fields
    cnx_count = 0
    for a in results:
        reconcile_advisory(a)        # severity/CVSS, products metadata, patch hints
        cnx = match_cnx_stack(a)
        a["cnxStack"]       = cnx.get("matched", False)
        a["cnxTier"]        = cnx.get("tier", "")
        a["cnxEol"]         = cnx.get("eol", False)
        a["cnxEolProducts"] = cnx.get("eol_products", [])
        a["cnxVendors"]     = cnx.get("vendors", [])
        if a["cnxStack"]: cnx_count += 1
    log.info(f"[CNX-STACK] {cnx_count}/{len(results)} advisories matched to CNX asset inventory")
    return results

# ─── AUTH ─────────────────────────────────────────────────────────────────────
def require_auth(f):
    """
    Accepts either ACCESS_CODE (full access) or VIEWER_ACCESS_CODE (read-only).
    Sets request.access_role to "admin" or "viewer" for downstream checks —
    see require_full_access below, which blocks viewers from write routes.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        _body = request.get_json(silent=True) or {}
        token = (request.headers.get("x-access-code")
                 or request.args.get("access_code","")
                 or _body.get("accessCode")
                 or _body.get("code"))
        if not ACCESS_CODE:
            request.access_role = "admin"
            return f(*args, **kwargs)
        if token == ACCESS_CODE:
            request.access_role = "admin"
            return f(*args, **kwargs)
        if VIEWER_ACCESS_CODE and token == VIEWER_ACCESS_CODE:
            request.access_role = "viewer"
            return f(*args, **kwargs)
        return jsonify({"error":"Unauthorized"}), 401
    return decorated

def require_full_access(f):
    """
    Blocks the read-only viewer role from write/action endpoints.
    Stack directly under @require_auth (which sets request.access_role) — e.g.:
        @app.route("/ack", methods=["POST"])
        @require_auth
        @require_full_access
        def set_ack(): ...
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if getattr(request, "access_role", "admin") == "viewer":
            return jsonify({"error":"Read-only access",
                             "message":"This action requires full access. Contact the GSE team."}), 403
        return f(*args, **kwargs)
    return decorated

# ─── ROUTES ───────────────────────────────────────────────────────────────────
START_TIME = time.time()

@app.route("/")
def root():
    return jsonify({"name":"Security Advisory Proxy","version":"v2","status":"running",
        "sources":SOURCE_COUNT,"uptime":int(time.time()-START_TIME)})

def _rss_mb():
    """Resident memory of this process in MB (Linux /proc) — None elsewhere. Free tier limit is 512 MB."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024)
    except Exception:
        return None

# ─── LIVE THREAT MAP ──────────────────────────────────────────────────────────
# Free public feeds only: abuse.ch Feodo Tracker (botnet command servers, with country + malware)
# and SANS ISC DShield (top scanning/attacking IPs from sensors). Refreshed in the background
# at most every 15 min; the endpoint always answers from cache.
_CC = {
 "US":("United States",39,-98),"CA":("Canada",56,-106),"MX":("Mexico",23,-102),"BR":("Brazil",-10,-52),"AR":("Argentina",-34,-64),
 "CL":("Chile",-33,-71),"CO":("Colombia",4,-72),"PE":("Peru",-9,-75),"VE":("Venezuela",7,-66),"EC":("Ecuador",-1.8,-78),"PA":("Panama",8.5,-80),
 "GB":("United Kingdom",54,-2),"IE":("Ireland",53,-8),"FR":("France",46,2),"DE":("Germany",51,10),"NL":("Netherlands",52,5),"BE":("Belgium",50.6,4.6),
 "LU":("Luxembourg",49.8,6.1),"ES":("Spain",40,-4),"PT":("Portugal",39.5,-8),"IT":("Italy",42.8,12.5),"CH":("Switzerland",46.8,8.2),"AT":("Austria",47.5,14.5),
 "PL":("Poland",52,19),"CZ":("Czechia",49.8,15.5),"SK":("Slovakia",48.7,19.5),"HU":("Hungary",47,19.5),"RO":("Romania",46,25),"BG":("Bulgaria",42.7,25.5),
 "GR":("Greece",39,22),"RS":("Serbia",44,21),"HR":("Croatia",45.1,15.2),"SI":("Slovenia",46.1,14.8),"UA":("Ukraine",49,32),"RU":("Russia",60,90),
 "BY":("Belarus",53.7,27.9),"MD":("Moldova",47,28.5),"SE":("Sweden",62,15),"NO":("Norway",61,9),"FI":("Finland",64,26),"DK":("Denmark",56,10),
 "IS":("Iceland",64.9,-18.6),"EE":("Estonia",58.6,25),"LV":("Latvia",56.9,24.6),"LT":("Lithuania",55.2,23.9),"CY":("Cyprus",35,33),
 "TR":("Turkey",39,35),"IL":("Israel",31.5,35),"IR":("Iran",32,53),"IQ":("Iraq",33,44),"SA":("Saudi Arabia",24,45),"AE":("UAE",24,54),"QA":("Qatar",25.3,51.2),
 "KW":("Kuwait",29.3,47.5),"JO":("Jordan",31,36.5),"LB":("Lebanon",33.9,35.9),"EG":("Egypt",26,30),"NG":("Nigeria",9,8),"ZA":("South Africa",-29,24),
 "KE":("Kenya",0,38),"MA":("Morocco",32,-6),"DZ":("Algeria",28,3),"TN":("Tunisia",34,9),"GH":("Ghana",7.9,-1.0),"ET":("Ethiopia",9,40),
 "IN":("India",21,78),"PK":("Pakistan",30,70),"BD":("Bangladesh",24,90),"LK":("Sri Lanka",7.8,80.7),"NP":("Nepal",28.4,84.1),"KZ":("Kazakhstan",48,68),
 "UZ":("Uzbekistan",41,64),"GE":("Georgia",42,43.5),"AM":("Armenia",40.1,45),"AZ":("Azerbaijan",40.4,47.7),"CN":("China",35,103),"HK":("Hong Kong",22.3,114.2),
 "TW":("Taiwan",23.7,121),"JP":("Japan",36,138),"KR":("South Korea",36.5,128),"VN":("Vietnam",16,108),"TH":("Thailand",15,101),"MY":("Malaysia",4,102),
 "SG":("Singapore",1.35,103.8),"ID":("Indonesia",-2,118),"PH":("Philippines",12,122),"KH":("Cambodia",12.6,104.9),"MM":("Myanmar",21,96),
 "AU":("Australia",-25,134),"NZ":("New Zealand",-41,174),
}
_LIVEMAP = {"updated": None, "updated_ts": 0, "points": [], "top_malware": [], "totals": {}, "sources": {}}
_livemap_lock = threading.Lock()
_livemap_running = threading.Event()
_dshield_geo: dict = {}          # ip -> country code (kept for the life of the process)
_IPV4_RX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_LIVEMAP_UA = {"User-Agent": "CNX-GSE-ThreatMap/1.0"}

_RADAR_RANGES = ("1d", "7d", "30d")
_RADAR_CACHE: dict = {}          # range -> {"ts","data","src"}
_radar_busy: set = set()

def _radar_fetch(rng):
    """Cloudflare Radar panels for one date range. Returns (data, source_status)."""
    tok = os.environ.get("CF_RADAR_TOKEN", "").strip()
    if not tok:
        return {}, {"ok": False, "error": "CF_RADAR_TOKEN not set"}
    base = "https://api.cloudflare.com/client/v4/radar/attacks"
    hdr = {"Authorization": f"Bearer {tok}", **_LIVEMAP_UA}

    def rget(path, **params):
        r = requests.get(base + path, headers=hdr, params={"dateRange": rng, "format": "json", **params}, timeout=20)
        r.raise_for_status()
        j = r.json()
        if not j.get("success", True):
            raise ValueError(str(j.get("errors"))[:100])
        return j.get("result") or {}

    def top_loc(res, cc_key, name_key):
        out = []
        for x in (res.get("top_0") or [])[:10]:
            try:
                cc = str(x.get(cc_key) or "").upper()
                ll = _CC.get(cc)
                out.append({"cc": cc, "name": x.get(name_key), "pct": round(float(x.get("value")), 1),
                            "lat": ll[1] if ll else None, "lon": ll[2] if ll else None})
            except (TypeError, ValueError):
                continue
        return out

    def summ(res):
        out = []
        for k, v in (res.get("summary_0") or {}).items():
            try:
                out.append({"name": str(k), "pct": round(float(v), 1)})
            except (TypeError, ValueError):
                continue
        return sorted(out, key=lambda x: -x["pct"])[:8]

    def pairs():
        out = []
        for x in (rget("/layer7/top/attacks", limit=12).get("top_0") or []):
            o = str(x.get("originCountryAlpha2") or "").upper()
            t = str(x.get("targetCountryAlpha2") or "").upper()
            if o in _CC and t in _CC and o != t:
                try:
                    out.append({"o": o, "t": t, "on": _CC[o][0], "tn": _CC[t][0], "pct": round(float(x.get("value")), 2),
                                "olat": _CC[o][1], "olon": _CC[o][2], "tlat": _CC[t][1], "tlon": _CC[t][2]})
                except (TypeError, ValueError):
                    continue
        return out

    radar, ok_n, errs = {}, 0, []
    for key, fn in (
        ("pairs",        pairs),
        ("top_attacked", lambda: top_loc(rget("/layer7/top/locations/target", limit=10), "targetCountryAlpha2", "targetCountryName")),
        ("top_origin",   lambda: top_loc(rget("/layer7/top/locations/origin", limit=10), "originCountryAlpha2", "originCountryName")),
        ("vectors",      lambda: summ(rget("/layer3/summary/VECTOR"))),
        ("violations",   lambda: summ(rget("/layer7/summary/MANAGED_RULES"))),
    ):
        try:
            radar[key] = fn()
            ok_n += 1
        except Exception as e:
            radar[key] = []
            errs.append(f"{key}: {str(e)[:60]}")
    return radar, {"ok": ok_n > 0, "count": ok_n, **({"error": "; ".join(errs)} if errs else {})}

def _radar_bg(rng):
    try:
        data, src = _radar_fetch(rng)
        with _livemap_lock:
            _RADAR_CACHE[rng] = {"ts": time.time(), "data": data, "src": src}
    except Exception as e:
        log.warning(f"[LIVEMAP] radar {rng} failed: {e}")
    finally:
        _radar_busy.discard(rng)

def _livemap_refresh():
    points: dict = {}
    malware = Counter()
    sources: dict = {}

    def pt(cc):
        cc = (cc or "").upper()
        if cc not in _CC:
            return None
        name, lat, lon = _CC[cc]
        return points.setdefault(cc, {"cc": cc, "country": name, "lat": lat, "lon": lon,
                                      "botnet_c2": 0, "scanners": 0, "malware": {}})
    # 1) abuse.ch Feodo Tracker — botnet command-and-control servers
    try:
        r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=20, headers=_LIVEMAP_UA)
        r.raise_for_status()
        data = r.json()
        data = data if isinstance(data, list) else data.get("blocklist", [])
        n = 0
        for d in data:
            if str(d.get("status", "")).lower() not in ("online", ""):
                continue
            p = pt(d.get("country"))
            if not p:
                continue
            p["botnet_c2"] += 1
            m = str(d.get("malware") or "unknown")
            p["malware"][m] = p["malware"].get(m, 0) + 1
            malware[m] += 1
            n += 1
        sources["feodo"] = {"ok": True, "count": n}
    except Exception as e:
        sources["feodo"] = {"ok": False, "error": str(e)[:120]}
    # 2) SANS ISC DShield — top attacking IPs (country looked up once per IP, politely)
    try:
        r = requests.get("https://isc.sans.edu/api/sources/attacks/50?json", timeout=20, headers=_LIVEMAP_UA)
        r.raise_for_status()
        rows = r.json()
        rows = rows if isinstance(rows, list) else []
        looked, n = 0, 0
        for d in rows:
            ip = str(d.get("source") or d.get("ip") or "").strip()
            if not _IPV4_RX.match(ip):
                continue
            weight = int(d.get("reports") or d.get("count") or d.get("attacks") or 1)
            cc = _dshield_geo.get(ip)
            if cc is None and looked < 25:
                looked += 1
                try:
                    g = requests.get(f"https://isc.sans.edu/api/ip/{ip}?json", timeout=10, headers=_LIVEMAP_UA).json()
                    cc = str((g.get("ip") or g).get("ascountry") or "")
                except Exception:
                    cc = ""
                _dshield_geo[ip] = cc
                time.sleep(1.1)
            p = pt(cc)
            if p:
                p["scanners"] += weight
                n += 1
        sources["dshield"] = {"ok": True, "count": n}
    except Exception as e:
        sources["dshield"] = {"ok": False, "error": str(e)[:120]}

    # 3) Cloudflare Radar (24h view is refreshed with the rest; 7d/30d are fetched on demand)
    radar, sources["radar"] = _radar_fetch("1d")
    with _livemap_lock:
        _RADAR_CACHE["1d"] = {"ts": time.time(), "data": radar, "src": sources["radar"]}

    pts = sorted(points.values(), key=lambda x: -(x["botnet_c2"] * 10 + x["scanners"]))
    with _livemap_lock:
        _LIVEMAP.update({
            "updated": datetime.now(timezone.utc).isoformat(), "updated_ts": time.time(),
            "points": pts, "sources": sources, "radar": radar,
            "top_malware": [{"name": k, "count": v} for k, v in malware.most_common(8)],
            "totals": {"botnet_c2": sum(p["botnet_c2"] for p in pts), "scanner_ips": sum(1 for p in pts if p["scanners"]),
                       "countries": len(pts)},
        })

def _livemap_refresh_safe():
    try:
        _livemap_refresh()
    except Exception as e:
        log.warning(f"[LIVEMAP] refresh failed: {e}")
    finally:
        _livemap_running.clear()

@app.route("/livemap")
@require_auth
def livemap():
    rng = request.args.get("range", "1d")
    if rng not in _RADAR_RANGES:
        rng = "1d"
    if time.time() - _LIVEMAP["updated_ts"] > 900 and not _livemap_running.is_set():
        _livemap_running.set()
        threading.Thread(target=_livemap_refresh_safe, daemon=True).start()
    with _livemap_lock:
        snap = dict(_LIVEMAP)
        cached = _RADAR_CACHE.get(rng)
    if rng != "1d" and (not cached or time.time() - cached["ts"] > 900) and rng not in _radar_busy:
        _radar_busy.add(rng)
        threading.Thread(target=_radar_bg, args=(rng,), daemon=True).start()
    snap["radar"] = (cached or {}).get("data", {})
    snap["radar_range"] = rng
    snap["radar_warming"] = cached is None
    snap["warming"] = snap["updated"] is None
    return jsonify(snap)

def _peak_rss_mb():
    """Highest resident memory this process has reached (MB). Linux reports KB; None where unsupported."""
    try:
        import resource
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
    except Exception:
        return None

@app.route("/health")
def health():
    return jsonify({"status":"ok","version":"v2","sources":SOURCE_COUNT,"uptime":int(time.time()-START_TIME),
                    "rss_mb":_rss_mb(),"peak_rss_mb":_peak_rss_mb(),
                    "refreshing":_bg_refresh_running.is_set() or _fetch_in_progress.is_set()})

@app.route("/auth/verify", methods=["POST"])
def auth_verify():
    data = request.get_json() or {}
    submitted = (data.get("code") or data.get("accessCode") or "").strip()
    if not ACCESS_CODE:
        log.info("[AUTH] ✅ SUCCESS (no ACCESS_CODE configured — open access)")
        return jsonify({"valid":True,"success":True,"role":"admin"})
    if submitted == ACCESS_CODE.strip():
        log.info("[AUTH] ✅ SUCCESS (full access)")
        return jsonify({"valid":True,"success":True,"role":"admin"})
    if VIEWER_ACCESS_CODE and submitted == VIEWER_ACCESS_CODE.strip():
        log.info("[AUTH] ✅ SUCCESS (viewer/read-only)")
        return jsonify({"valid":True,"success":True,"role":"viewer"})
    log.info("[AUTH] ❌ FAILED")
    return jsonify({"valid":False,"success":False,"error":"Invalid access code"}), 401

@app.route("/saved-searches", methods=["GET"])
@require_auth
def get_saved_searches():
    owner = request.args.get("owner","")
    return jsonify({"searches": supa_load_saved_searches(owner)})

@app.route("/saved-searches", methods=["POST"])
@require_auth
@require_full_access
def create_saved_search():
    data = request.get_json() or {}
    ok = supa_save_saved_search(data.get("name","Untitled"),data.get("owner",""),
                                 data.get("filters",{}),data.get("is_shared",False))
    return jsonify({"success":ok})

@app.route("/saved-searches/<int:sid>", methods=["DELETE"])
@require_auth
@require_full_access
def delete_saved_search(sid):
    return jsonify({"success":supa_delete_saved_search(sid)})

@app.route("/archive")
@require_auth
def get_archive():
    limit     = _clamp_int(request.args.get("limit"), 200, 1, 1000)
    offset    = _clamp_int(request.args.get("offset"), 0, 0, 1000000)
    days_back = _clamp_int(request.args.get("days"), 365, 1, 3650)
    severity  = request.args.get("severity","")
    source    = request.args.get("source","")
    q         = request.args.get("q","")
    if severity not in ("", "Critical", "High", "Medium", "Low"): severity = ""
    if not re.fullmatch(r"[\w.\-]{0,60}", source): source = ""
    res = supa_search_archive(limit=limit, offset=offset, severity=severity, source=source, days_back=days_back, q=q)
    if res is not None:
        items, total = res
        return jsonify({"total":total,"returned":len(items),"offset":offset,"advisories":items,"source":"archive"})
    # Fallback: older two-query loader (no paging; filter the search term here)
    items = supa_load_archived(limit=limit, offset=offset, severity=severity, source=source, days_back=days_back)
    ql = (q or "").strip().lower()
    if len(ql) >= 2:
        items = [a for a in items if any(ql in str(a.get(f) or "").lower() for f in ("id","title","cve","vendor","summary"))]
    return jsonify({"total":len(items),"returned":len(items),"offset":0,"advisories":items,"source":"archive","fallback":True})

@app.route("/cve-context/<cve_id>")
@require_auth
def get_cve_context(cve_id:str):
    if not (SUPABASE_URL and SUPABASE_KEY): return jsonify({"context":None})
    # Strict format check — value is interpolated into a PostgREST filter
    cve_id = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        return jsonify({"error":"Invalid CVE ID format"}), 400
    try:
        r=requests.get(f"{SUPABASE_URL}/rest/v1/cve_context_cache?cve_id=eq.{cve_id}&select=*",
                      headers=supa_headers(),timeout=8)
        if r.status_code==200 and r.json(): return jsonify({"context":r.json()[0]})
        return jsonify({"context":None})
    except Exception as e: return jsonify({"error":str(e)}),500


@app.route("/sla-audit")
@require_auth
def get_sla_audit():
    rows = supa_get_sla_audit(_clamp_int(request.args.get("days"), 365, 1, 3650))
    return jsonify({"total":len(rows),"breaches":rows})

@app.route("/feed-metrics-history")
@require_auth
def feed_metrics_history():
    """Return last 7 days of feed_metrics for sparklines in Feed Health Monitor."""
    if not (SUPABASE_URL and SUPABASE_KEY): return jsonify({"metrics":[]})
    try:
        cutoff=(datetime.now(timezone.utc)-timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        r=requests.get(
            f"{SUPABASE_URL}/rest/v1/feed_metrics?select=source_id,fetched_at,item_count,success"
            f"&fetched_at=gte.{cutoff}&order=fetched_at.desc&limit=15000",
            headers=supa_headers(),timeout=10)
        if r.status_code==200: return jsonify({"metrics":r.json()})
        return jsonify({"metrics":[]})
    except Exception as e: return jsonify({"error":str(e),"metrics":[]}),500


def _supabase_key_role() -> str:
    """Role of SUPABASE_KEY (never the key itself): service_role/secret vs anon/publishable.
    supabase/grants.sql assumes the backend uses the service_role (secret) key."""
    import base64
    k = SUPABASE_KEY or ""
    if not k: return "not set"
    if k.startswith("sb_secret_"):      return "service_role (secret key)"
    if k.startswith("sb_publishable_"): return "anon (publishable key) — switch to the secret key"
    try:
        seg = k.split(".")[1]; seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg)).get("role", "unknown")
    except Exception:
        return "unknown"

@app.route("/db-health")
@require_auth
def db_health():
    """Database health check — shows cache state, row counts, oldest/newest items."""
    try:
        stats = {}
        # advisory_cache stats
        r = requests.get(f"{SUPABASE_URL}/rest/v1/advisory_cache?select=id,published,severity,is_kev,is_zero_day&limit=15000",
                        headers={**supa_headers(),"Prefer":"count=exact"}, timeout=10)
        if r.status_code in (200, 206):   # 206 = partial page when Prefer: count=exact
            rows = r.json()
            total = int(r.headers.get("Content-Range","0").split("/")[-1]) if "Content-Range" in r.headers else len(rows)
            published_dates = [row.get("published","") for row in rows if row.get("published")]
            published_dates.sort()
            stats["advisory_cache"] = {
                "total_rows": total,
                "oldest_published": published_dates[0] if published_dates else None,
                "newest_published": published_dates[-1] if published_dates else None,
                "kev_count": sum(1 for row in rows if row.get("is_kev")),
                "zero_day_count": sum(1 for row in rows if row.get("is_zero_day")),
                "critical_count": sum(1 for row in rows if row.get("severity") == "Critical"),
            }
        # acknowledgments stats
        r2 = requests.get(f"{SUPABASE_URL}/rest/v1/acknowledgments?select=id,status&limit=1000",
                         headers={**supa_headers(),"Prefer":"count=exact"}, timeout=10)
        if r2.status_code in (200, 206):
            acks = r2.json()
            status_counts = Counter(a.get("status","") for a in acks)
            ack_total = int(r2.headers.get("Content-Range","0/0").split("/")[-1] or len(acks)) if "/" in r2.headers.get("Content-Range","") else len(acks)
            stats["acknowledgments"] = {"total": ack_total, "sampled": len(acks), "by_status (sample)": dict(status_counts)}
        stats["supabase_key_role"] = _supabase_key_role()
        return jsonify({"success": True, "stats": stats, "timestamp": datetime.now(timezone.utc).isoformat()})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/sources")
@require_auth
def sources():
    return jsonify({"total":SOURCE_COUNT,"sources":list(TRUSTED_FEEDS.keys()),"oem_tier1":list(OEM_TIER1)})

# Track background refresh so we never run two at once
_bg_refresh_running = threading.Event()   # set = refresh in progress
# Bandwidth guard: a forced refresh (every dashboard page load sends force=true) re-fetches all feeds and
# re-writes ~15k rows to Supabase. Allow one per window; other callers just get the cache.
_FORCE_MIN_GAP_S = 600
_last_force_refresh = 0.0

def _advisories_response(result):
    """JSON body + ETag. If the client already has this exact list, send 304 (no body) — most
    auto-refreshes find nothing new, so this removes most of the download."""
    adv_json = json.dumps(result.get("advisories", []), separators=(",", ":"), default=str)
    tag = hashlib.md5(adv_json.encode("utf-8")).hexdigest()
    inm = (request.headers.get("If-None-Match") or "").replace("W/", "").replace('"', "")
    if inm and tag in inm:
        r = Response(status=304)
    else:
        body = '{"total":%d,"generated":%s,"source":%s,"advisories":%s}' % (
            int(result.get("total", 0)), json.dumps(result.get("generated")), json.dumps(result.get("source")), adv_json)
        r = Response(body, mimetype="application/json")
    r.headers["ETag"] = '"%s"' % tag
    r.headers["Cache-Control"] = "private, no-cache"
    return r

@app.route("/advisories")
@require_auth
def advisories():
    """
    Fast-path advisory fetch with request coalescing.

    Core principle: ALWAYS respond fast (< 3s) by serving Supabase cache.
    Never hold the response waiting for a slow live feed fetch.

    Flow:
      1. Acquire coalescing lock (non-blocking)
         - If acquired: load Supabase cache → respond immediately → release lock
           Then optionally kick off background refresh (non-blocking thread)
         - If not acquired: wait for in-progress load to finish → share its result
      2. Background refresh (fetch_all_advisories) runs in a daemon thread,
         completely decoupled from the HTTP response. Lock is NOT held during it.
      3. On cold start (cache empty): return empty immediately + trigger bg refresh.
         Frontend will auto-retry via its refresh timer and get data once bg completes.

    This eliminates the deadlock where a slow live fetch held the lock for 45s,
    causing all subsequent requests to queue, timeout, and show Proxy Error.
    """
    global _advisories_result
    try:
        force = request.args.get("force","false").lower() == "true"

        if SUPABASE_URL:
            # ── Step 1: coalesced Supabase cache read (fast, ~2s) ────────
            acquired = _advisories_lock.acquire(blocking=False)
            if acquired:
                _advisories_event.clear()
                try:
                    cached = supa_load_advisory_cache()
                    result = {
                        "total":     len(cached),
                        "generated": datetime.now(timezone.utc).isoformat(),
                        "advisories":[slim_advisory(a) for a in cached[:15000]],
                        "source":    "cache" if cached else "empty",
                    }
                    _advisories_result = result
                    log.info(f"[ADVISORIES] Cache {'hit' if cached else 'empty'}: {len(cached)} items (force={force})")
                finally:
                    _advisories_event.set()    # release waiters immediately after cache read
                    _advisories_lock.release() # lock held only for the fast cache read

                # ── Step 2: background refresh (decoupled from response) ──
                # Runs when: force=true, OR cache was empty (cold start)
                global _last_force_refresh
                if force and cached and time.time() - _last_force_refresh < _FORCE_MIN_GAP_S:
                    log.info("[ADVISORIES] Forced refresh skipped (one ran in the last %ds) — serving cache" % _FORCE_MIN_GAP_S)
                    force = False
                should_refresh = force or not cached
                if should_refresh and not _bg_refresh_running.is_set():
                    _last_force_refresh = time.time()
                    _bg_refresh_running.set()
                    def _bg_refresh():
                        try:
                            log.info("[ADVISORIES] Background refresh started")
                            fresh = fetch_all_advisories()
                            if fresh:
                                supa_save_advisory_cache(fresh)
                                # Invalidate in-memory cache so next request reads fresh data
                                global _mem_advisory_cache, _mem_advisory_ts
                                with _mem_advisory_lock:
                                    _mem_advisory_cache = []
                                    _mem_advisory_ts    = 0.0
                                log.info(f"[ADVISORIES] Background refresh complete: {len(fresh)} advisories saved — mem cache invalidated")
                        except Exception as e:
                            log.error(f"[ADVISORIES] Background refresh failed: {e}")
                        finally:
                            _bg_refresh_running.clear()
                            _release_memory()
                    threading.Thread(target=_bg_refresh, daemon=True).start()
                elif should_refresh:
                    log.info("[ADVISORIES] Background refresh already running — skipping duplicate")

                return _advisories_response(result)

            else:
                # ── Another thread is loading cache — wait and share result ─
                log.info("[ADVISORIES] Coalescing: waiting for in-progress cache read")
                got = _advisories_event.wait(timeout=10)  # cache read is fast; 10s plenty
                if got and _advisories_result:
                    log.info(f"[ADVISORIES] Coalesced: {_advisories_result.get('total',0)} items")
                    return _advisories_response(_advisories_result)
                # Timeout on cache read — return whatever we have or empty
                log.warning("[ADVISORIES] Coalescing timeout on cache read")
                if _advisories_result:
                    return jsonify({**_advisories_result, "source":"stale"})
                return jsonify({"total":0,"advisories":[],"source":"empty",
                                "generated":datetime.now(timezone.utc).isoformat()})

        # No Supabase — live fetch (dev/local mode only)
        all_adv = fetch_all_advisories()
        return jsonify({"total":len(all_adv),"generated":datetime.now(timezone.utc).isoformat(),
            "advisories":[slim_advisory(a) for a in all_adv[:15000]],"source":"live"})

    except Exception as e:
        log.error(f"[ADVISORIES] Unhandled error: {e}")
        _advisories_event.set()   # never leave waiters hanging
        try:
            if _advisories_lock.locked(): _advisories_lock.release()
        except: pass
        return jsonify({"error":"Failed to fetch advisories"}), 500

@app.route("/advisories/critical")
@require_auth
def advisories_critical():
    all_adv = fetch_all_advisories()
    crit = [a for a in all_adv if a.get("severity")=="Critical" or a.get("zeroDay")]
    return jsonify({"total":len(crit),"advisories":crit})

# ─── ACKNOWLEDGE ──────────────────────────────────────────────────────────────
@app.route("/ack", methods=["GET"])
@require_auth
def get_acks():
    acks = supa_get_acks()
    return jsonify({"acks":acks,"count":len(acks),"persistent":bool(SUPABASE_URL)})

@app.route("/ack", methods=["POST"])
@require_auth
@require_full_access
def set_ack():
    data        = request.get_json() or {}
    advisory_id = data.get("id","").strip()
    by          = data.get("by","Team Member").strip()[:50]
    note        = data.get("note","").strip()[:300]
    status      = data.get("status","In Review").strip()[:50]
    assigned_to = data.get("assigned_to","").strip()[:80]
    ai_triage   = data.get("ai_triage","").strip()[:500]
    if not advisory_id: return jsonify({"error":"Missing advisory id"}), 400
    ok = supa_set_ack(advisory_id, by, note, status, assigned_to, ai_triage)
    at = datetime.now(timezone.utc).isoformat()
    log.info(f"[ACK] {advisory_id} by {by} → {status}" + (f" → {assigned_to}" if assigned_to else ""))
    return jsonify({"success":True,"id":advisory_id,"by":by,"at":at,"note":note,
                    "status":status,"assigned_to":assigned_to,"ai_triage":ai_triage,"persisted":ok})

@app.route("/ack/bulk", methods=["POST"])
@require_auth
@require_full_access
def bulk_ack():
    """Bulk ack/status-update up to 100 advisories at once."""
    d=request.get_json() or {}
    ids=d.get("ids",[]); by=d.get("by",""); note=d.get("note",""); status=d.get("status","In Review")
    if not ids or not by: return jsonify({"error":"ids and by required"}),400
    ok=sum(1 for aid in ids[:100] if supa_set_ack(aid,by,note,status))
    return jsonify({"success":True,"updated":ok,"total":len(ids)})


@app.route("/ack/<path:advisory_id>", methods=["DELETE"])
@require_auth
@require_full_access
def clear_ack(advisory_id):
    data = request.get_json() or {}
    by   = data.get("by","").strip()
    ok   = supa_delete_ack(advisory_id, by)
    if ok: return jsonify({"success":True})
    return jsonify({"error":"Delete failed or not authorised — only the person who acknowledged can undo"}), 403

# ─── CACHE MANAGEMENT ─────────────────────────────────────────────────────────
def _is_public_http_url(url: str) -> bool:
    """
    SSRF guard: True only for http(s) URLs whose host resolves exclusively to
    public IPs. Blocks loopback, private (10/172.16/192.168), link-local
    (169.254.x — incl. Azure/AWS instance metadata), CGNAT, multicast, reserved.
    """
    import ipaddress, socket
    from urllib.parse import urlparse
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        port = p.port or (443 if p.scheme == "https" else 80)
        infos = socket.getaddrinfo(p.hostname, port, proto=socket.IPPROTO_TCP)
        if not infos:
            return False
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
            if not ip.is_global:
                return False
        return True
    except Exception:
        return False

@app.route("/feed-check")
@require_auth
def feed_check():
    """
    Check if a single RSS feed URL is reachable and returns items.
    Used by the Feed Health Monitor on the frontend.
    Query params: url=<rss_feed_url>
    Returns: {ok, item_count, last_item_date, http_code, error}
    """
    url = request.args.get("url","").strip()
    if not url:
        return jsonify({"ok":False,"error":"No URL provided","item_count":0}), 400
    if not _is_public_http_url(url):
        return jsonify({"ok":False,"error":"Invalid or non-public URL","item_count":0}), 400

    try:
        hdrs = {
            "User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept":"application/rss+xml,application/atom+xml,application/xml,text/xml,*/*",
        }
        # Follow redirects manually so each hop is re-checked — a public URL
        # must not be able to 302 us into an internal address.
        resp = None
        for _ in range(4):
            resp = requests.get(url, timeout=12, headers=hdrs, allow_redirects=False)
            if resp.is_redirect and resp.headers.get("Location"):
                url = requests.compat.urljoin(url, resp.headers["Location"])
                if not _is_public_http_url(url):
                    return jsonify({"ok":False,"error":"Redirected to a non-public URL","item_count":0}), 400
                continue
            break
        http_code = resp.status_code
        if resp.status_code >= 400:
            return jsonify({
                "ok":False,"item_count":0,"http_code":http_code,
                "error":f"HTTP {http_code} — feed URL may have changed or moved"
            })

        feed = feedparser.parse(resp.content)
        item_count = len(feed.entries or [])

        # Get date of most recent item
        last_item_date = None
        if feed.entries:
            entry = feed.entries[0]
            for attr in ["published_parsed","updated_parsed"]:
                val = getattr(entry, attr, None)
                if val:
                    try:
                        last_item_date = datetime(*val[:6], tzinfo=timezone.utc).isoformat()
                        break
                    except: pass

        # Bozo = feed parsed but had errors (malformed XML etc)
        bozo_warning = None
        if feed.bozo and item_count == 0:
            bozo_warning = "Feed returned malformed XML — may still be partially functional"

        return jsonify({
            "ok": item_count > 0,
            "item_count": item_count,
            "last_item_date": last_item_date,
            "http_code": http_code,
            "feed_title": feed.feed.get("title","") if hasattr(feed,"feed") else "",
            "error": bozo_warning if item_count == 0 else None,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        })

    except requests.exceptions.SSLError:
        return jsonify({"ok":False,"item_count":0,"http_code":None,
            "error":"SSL certificate error — feed may have changed domain"})
    except requests.exceptions.ConnectionError:
        return jsonify({"ok":False,"item_count":0,"http_code":None,
            "error":"Connection refused — feed URL may no longer exist"})
    except requests.exceptions.Timeout:
        return jsonify({"ok":False,"item_count":0,"http_code":None,
            "error":"Timeout after 12s — feed server not responding"})
    except Exception as e:
        return jsonify({"ok":False,"item_count":0,"http_code":None,
            "error":str(e)[:120]})


@app.route("/cache/clear", methods=["POST"])
@require_auth
@require_full_access
def clear_advisory_cache():
    global _mem_advisory_cache, _mem_advisory_ts
    with _mem_advisory_lock:
        _mem_advisory_cache = []
        _mem_advisory_ts    = 0.0
    log.info("[MEM-CACHE] Cleared via /cache/clear")
    if not (SUPABASE_URL and SUPABASE_KEY): return jsonify({"error":"Supabase not configured"}), 503
    try:
        r = requests.delete(f"{SUPABASE_URL}/rest/v1/advisory_cache?fetched_at=gte.2000-01-01",
                            headers=supa_headers(), timeout=10)
        log.info(f"[CACHE] Cleared: {r.status_code}")
        return jsonify({"success":True})
    except Exception as e: return jsonify({"error":str(e)}), 500

@app.route("/source-config", methods=["GET"])
@require_auth
def get_source_config():
    return jsonify({"config":supa_get_source_config()})

@app.route("/source-config", methods=["POST"])
@require_auth
@require_full_access
def set_source_config_route():
    data = request.get_json() or {}
    # Accept both 'id' and 'source_id' field names (frontend sends 'source_id')
    src_id = data.get("id","") or data.get("source_id","")
    ok = supa_set_source_config(src_id, data.get("enabled",True), data.get("by","Team Member"))
    return jsonify({"success":ok})

@app.route("/source-config/clear", methods=["POST"])
@require_auth
@require_full_access
def clear_source_config():
    if not (SUPABASE_URL and SUPABASE_KEY): return jsonify({"error":"Supabase not configured"}), 503
    try:
        r = requests.delete(f"{SUPABASE_URL}/rest/v1/source_config?updated_at=gte.2000-01-01",
                            headers=supa_headers(), timeout=10)
        return jsonify({"success":True})
    except Exception as e: return jsonify({"error":str(e)}), 500

# ─── EMAIL ────────────────────────────────────────────────────────────────────
def build_email_html(advisories:list) -> str:
    critical  = [a for a in advisories if a.get("severity")=="Critical"]
    high      = [a for a in advisories if a.get("severity")=="High"]
    zero_days = [a for a in advisories if a.get("zeroDay")]
    today     = datetime.now().strftime("%A, %d %B %Y")
    recs = []
    if zero_days: recs.append(f"🚨 {len(zero_days)} zero-day exploit(s) — patch immediately")
    if critical:  recs.append(f"⚠️ {len(critical)} critical CVEs require action within 24 hours")
    if any("microsoft" in a.get("source","").lower() for a in advisories): recs.append("🪟 Microsoft patches available — schedule via WSUS/Intune")
    if any("fortinet" in a.get("title","").lower() for a in advisories): recs.append("🔒 Fortinet advisory — verify FortiOS patch status")
    if any("cisco" in a.get("title","").lower() for a in advisories): recs.append("🌐 Cisco advisory — review IOS XE/ASA exposure")
    if not recs: recs.append("✅ No critical action items today")
    def rows(items, n=10):
        out=""
        for a in items[:n]:
            sc={"Critical":"#7f1d1d","High":"#78350f"}.get(a.get("severity",""),"#1e3a5f")
            cve=f'<code style="color:#60a5fa;font-size:11px;margin-left:6px;">{a["cve"]}</code>' if a.get("cve") else ""
            out+=f'<tr><td style="padding:6px 10px;border-bottom:1px solid #2a2a2a;"><span style="background:{sc};color:#fff;font-size:10px;padding:1px 6px;border-radius:3px;">{a.get("severity","?")}</span>{cve}</td><td style="padding:6px 10px;border-bottom:1px solid #2a2a2a;color:#e5e7eb;font-size:12px;">{a.get("title","")[:90]}</td><td style="padding:6px 10px;border-bottom:1px solid #2a2a2a;color:#9ca3af;font-size:11px;">{a.get("source","")}</td></tr>'
        return out
    zd = f'<div style="background:#2d0a0a;border:1px solid #dc2626;border-radius:6px;padding:12px 16px;margin-bottom:16px;"><p style="margin:0;font-size:13px;color:#fca5a5;">🚨 <strong>{len(zero_days)} Zero-Day(s)</strong> — Immediate patching required.</p></div>' if zero_days else ""
    ct = f'<div style="background:#161616;border:1px solid #2a2a2a;border-radius:6px;margin-bottom:16px;overflow:hidden;"><div style="padding:12px 16px;border-bottom:1px solid #2a2a2a;"><h2 style="margin:0;font-size:13px;color:#fca5a5;text-transform:uppercase;">Critical Advisories</h2></div><table style="width:100%;border-collapse:collapse;"><tr style="background:#1a1a1a;"><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Severity</th><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Title</th><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Source</th></tr>{rows(critical)}</table></div>' if critical else ""
    ht = f'<div style="background:#161616;border:1px solid #2a2a2a;border-radius:6px;margin-bottom:16px;overflow:hidden;"><div style="padding:12px 16px;border-bottom:1px solid #2a2a2a;"><h2 style="margin:0;font-size:13px;color:#fcd34d;text-transform:uppercase;">High Severity</h2></div><table style="width:100%;border-collapse:collapse;"><tr style="background:#1a1a1a;"><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Severity</th><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Title</th><th style="padding:6px 10px;text-align:left;font-size:11px;color:#6b7280;">Source</th></tr>{rows(high,8)}</table></div>' if high else ""
    recs_html="".join(f"<li>{r}</li>" for r in recs)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"></head>
<body style="background:#0f0f0f;font-family:Arial,sans-serif;color:#e5e7eb;margin:0;padding:0;">
<div style="max-width:680px;margin:0 auto;padding:24px 16px;">
<div style="background:#161616;border:1px solid #2a2a2a;border-radius:8px;padding:20px 24px;margin-bottom:16px;">
<h1 style="margin:0;font-size:17px;font-weight:600;color:#fff;">🛡️ Security Advisory Daily Digest</h1>
<p style="margin:4px 0 0;font-size:12px;color:#9ca3af;">Concentrix Endpoint Security — {today}</p></div>
<div style="display:flex;gap:10px;margin-bottom:16px;">
<div style="flex:1;background:#161616;border:1px solid #2a2a2a;border-radius:6px;padding:12px;text-align:center;"><div style="font-size:22px;font-weight:700;color:#fff;">{len(advisories)}</div><div style="font-size:11px;color:#9ca3af;">Total</div></div>
<div style="flex:1;background:#1c0a0a;border:1px solid #7f1d1d;border-radius:6px;padding:12px;text-align:center;"><div style="font-size:22px;font-weight:700;color:#fca5a5;">{len(critical)}</div><div style="font-size:11px;color:#9ca3af;">Critical</div></div>
<div style="flex:1;background:#1c1100;border:1px solid #78350f;border-radius:6px;padding:12px;text-align:center;"><div style="font-size:22px;font-weight:700;color:#fcd34d;">{len(high)}</div><div style="font-size:11px;color:#9ca3af;">High</div></div>
<div style="flex:1;background:#1a0a0e;border:1px solid #9f1239;border-radius:6px;padding:12px;text-align:center;"><div style="font-size:22px;font-weight:700;color:#f9a8d4;">{len(zero_days)}</div><div style="font-size:11px;color:#9ca3af;">Zero-Days</div></div>
</div>{zd}
<div style="background:#0d1117;border:1px solid #2a2a2a;border-radius:6px;padding:16px;margin-bottom:16px;">
<h2 style="margin:0 0 10px;font-size:13px;color:#9ca3af;text-transform:uppercase;">Recommended Actions</h2>
<ul style="margin:0;padding-left:16px;font-size:13px;color:#e5e7eb;line-height:1.8;">{recs_html}</ul></div>
{ct}{ht}
<div style="text-align:center;padding:16px;font-size:11px;color:#4b5563;">
<p style="margin:0;">Concentrix Endpoint Security · Security Advisory Monitor v2</p>
<p style="margin:4px 0 0;">Monitoring {SOURCE_COUNT} sources · <a href="https://ssipankajsingh.github.io/security-advisory-dashboard/" style="color:#60a5fa;">View Dashboard</a></p>
</div></div></body></html>"""

# Cooldown: prevent same CVEs being alerted more than once per 2 hours
_notified_cves: dict = {}
NOTIFY_COOLDOWN_SECONDS = 7200  # 2 hours

@app.route("/notify/critical", methods=["POST"])
@require_auth
@require_full_access
def notify_critical():
    """
    Instant alert for Critical/Zero-Day advisories.
    Called from frontend when new critical items are detected in a refresh.
    Sends Teams card + email immediately.
    """
    data = request.get_json() or {}
    advisories = data.get("advisories", [])
    webhook_url = data.get("webhookUrl", "")
    to_email    = data.get("to", "")
    from_email  = data.get("from", "")
    sender_name = data.get("senderName", "Concentrix SOC Dashboard")

    if not advisories:
        return jsonify({"error": "No advisories provided"}), 400

    # Cooldown: skip CVEs already alerted within last 2 hours
    now_ts = datetime.now(timezone.utc).timestamp()
    truly_new = [a for a in advisories
                 if now_ts - _notified_cves.get(a.get("cve") or a.get("id",""), 0)
                 > NOTIFY_COOLDOWN_SECONDS]
    # Update cooldown timestamps for newly alerted CVEs
    for a in truly_new:
        _notified_cves[a.get("cve") or a.get("id","")] = now_ts
    # Purge stale cooldown entries
    stale = [k for k,v in _notified_cves.items() if now_ts-v > NOTIFY_COOLDOWN_SECONDS*2]
    for k in stale: _notified_cves.pop(k, None)

    if not truly_new:
        log.info(f"[NOTIFY] {len(advisories)} items in cooldown — skipping duplicate alert")
        return jsonify({"sent":False,"reason":"cooldown","skipped":len(advisories)}), 200
    advisories = truly_new

    sent = {"teams": False, "email": False}

    # ── Teams instant alert ──────────────────────────────────────────
    if webhook_url:
        try:
            critical  = [a for a in advisories if a.get("severity") == "Critical"]
            zero_days = [a for a in advisories if a.get("zeroDay")]
            top = sorted(advisories, key=lambda a: (
                0 if a.get("zeroDay") else 1,
                0 if a.get("severity") == "Critical" else 1
            ))[:5]

            facts = []
            for a in top:
                label = f"{'🔴 0-DAY ' if a.get('zeroDay') else ''}[{a.get('severity','?')}] {a.get('cve') or a.get('id','')[:40]}"
                facts.append({"title": label, "value": (a.get("title",""))[:80]})

            card = {
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard", "version": "1.4",
                        "body": [
                            {"type":"TextBlock","size":"Large","weight":"Bolder",
                             "text":f"🚨 INSTANT ALERT — {len(critical)} Critical, {len(zero_days)} Zero-Day",
                             "color":"Attention"},
                            {"type":"TextBlock","text":f"Detected at {datetime.now(timezone.utc).strftime('%d %b %Y %H:%M UTC')}","isSubtle":True,"wrap":True},
                            {"type":"FactSet","facts":facts},
                            {"type":"TextBlock","text":"⚡ Requires immediate attention. Open the dashboard for full details.","wrap":True,"color":"Warning"}
                        ],
                        "actions": [{"type":"Action.OpenUrl","title":"Open Dashboard",
                            "url":"https://ssipankajsingh.github.io/security-advisory-dashboard/"}]
                    }
                }]
            }
            resp = requests.post(webhook_url, json=card, timeout=10)
            sent["teams"] = resp.status_code in (200, 202)
        except Exception as e:
            log.warning(f"[ALERT] Teams failed: {e}")

    # ── Email instant alert ──────────────────────────────────────────
    if to_email and SENDGRID_API_KEY:
        try:
            top5 = sorted(advisories, key=lambda a: (0 if a.get("zeroDay") else 1, 0 if a.get("severity")=="Critical" else 1))[:5]
            rows = "".join(f"""
            <tr>
              <td style="padding:6px 10px;border-bottom:1px solid #f0f0f0">
                <span style="background:{'#dc2626' if a.get('severity')=='Critical' else '#ea580c'};color:#fff;border-radius:3px;padding:1px 6px;font-size:11px;font-weight:700">{a.get('severity','?')}</span>
                {' <span style="background:#7c3aed;color:#fff;border-radius:3px;padding:1px 6px;font-size:11px">0-DAY</span>' if a.get('zeroDay') else ''}
              </td>
              <td style="padding:6px 10px;border-bottom:1px solid #f0f0f0;font-weight:600;color:#1a1a1a">{a.get('cve') or a.get('id','')[:40]}</td>
              <td style="padding:6px 10px;border-bottom:1px solid #f0f0f0;color:#555">{(a.get('title',''))[:70]}</td>
              <td style="padding:6px 10px;border-bottom:1px solid #f0f0f0;color:#888;font-size:12px">{a.get('source','')}</td>
            </tr>""" for a in top5)

            html = f"""<!DOCTYPE html><html><body style="font-family:Inter,sans-serif;background:#f5f5f5;padding:20px">
            <div style="max-width:680px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden">
              <div style="background:#dc2626;padding:20px 24px">
                <h1 style="color:#fff;margin:0;font-size:20px">🚨 Instant Security Alert</h1>
                <p style="color:#fca5a5;margin:6px 0 0;font-size:13px">
                  {len([a for a in advisories if a.get('severity')=='Critical'])} Critical · 
                  {len([a for a in advisories if a.get('zeroDay')])} Zero-Day · 
                  Detected {datetime.now(timezone.utc).strftime('%d %b %Y %H:%M UTC')}
                </p>
              </div>
              <div style="padding:20px 24px">
                <p style="color:#444;font-size:13px;margin:0 0 16px">New critical advisories require your immediate attention:</p>
                <table style="width:100%;border-collapse:collapse;font-size:13px">
                  <thead><tr style="background:#f8f8f8">
                    <th style="padding:8px 10px;text-align:left;color:#888;font-size:11px;text-transform:uppercase">Severity</th>
                    <th style="padding:8px 10px;text-align:left;color:#888;font-size:11px;text-transform:uppercase">CVE</th>
                    <th style="padding:8px 10px;text-align:left;color:#888;font-size:11px;text-transform:uppercase">Title</th>
                    <th style="padding:8px 10px;text-align:left;color:#888;font-size:11px;text-transform:uppercase">Source</th>
                  </tr></thead>
                  <tbody>{rows}</tbody>
                </table>
                <div style="margin-top:20px;text-align:center">
                  <a href="https://ssipankajsingh.github.io/security-advisory-dashboard/" 
                     style="background:#dc2626;color:#fff;padding:10px 24px;border-radius:6px;text-decoration:none;font-weight:600;font-size:13px">
                    Open Dashboard →
                  </a>
                </div>
              </div>
              <div style="background:#f8f8f8;padding:12px 24px;text-align:center;font-size:11px;color:#aaa">
                Concentrix GSE · Security Advisory Dashboard · Instant Alert
              </div>
            </div></body></html>"""

            payload = {
                "personalizations": [{"to": [{"email": to_email}]}],
                "from": {"email": from_email or "security-alerts@concentrix.com", "name": sender_name},
                "subject": f"🚨 Instant Alert: {len([a for a in advisories if a.get('severity')=='Critical'])} Critical / {len([a for a in advisories if a.get('zeroDay')])} Zero-Day Advisories",
                "content": [{"type": "text/html", "value": html}]
            }
            resp = requests.post("https://api.sendgrid.com/v3/mail/send",
                headers={"Authorization":f"Bearer {SENDGRID_API_KEY}","Content-Type":"application/json"},
                json=payload, timeout=15)
            sent["email"] = resp.status_code == 202
        except Exception as e:
            log.warning(f"[ALERT] Email failed: {e}")

    return jsonify({"success": True, "sent": sent, "count": len(advisories)})


@app.route("/email-weekly", methods=["POST"])
@require_auth
@require_full_access
def email_weekly():
    """
    Send a weekly summary report of top advisories.
    Groups by severity, shows team acknowledgment stats, highlights zero-days.
    """
    data       = request.get_json() or {}
    to_email   = data.get("to","")
    from_email = data.get("from","")
    sender_name= data.get("senderName","Concentrix SOC Dashboard")
    week_start = data.get("weekStart","")  # ISO date string

    if not to_email:
        return jsonify({"error":"No recipient"}), 400

    # Load advisories from cache
    advisories = []
    try:
        advisories = supa_load_advisory_cache()
    except Exception as e:
        log.warning(f"[WEEKLY] Cache load failed: {e}")

    if not advisories:
        return jsonify({"error":"No advisory data available"}), 400

    # Group by severity
    by_sev = {"Critical":[],"High":[],"Medium":[],"Low":[],"Unknown":[]}
    for a in advisories:
        sev = a.get("severity","Unknown")
        if sev in by_sev: by_sev[sev].append(a)

    total     = len(advisories)
    zero_days = [a for a in advisories if a.get("zeroDay")]
    oem_items = [a for a in advisories if a.get("isOEM")]

    def sev_section(sev, items, color):
        if not items: return ""
        top = items[:8]
        rows = "".join(f"""
        <tr>
          <td style="padding:6px 10px;border-bottom:1px solid #f5f5f5;font-weight:600;font-size:12px;color:#1a1a1a">{a.get('cve') or a.get('id','')[:35]}</td>
          <td style="padding:6px 10px;border-bottom:1px solid #f5f5f5;color:#555;font-size:12px">{(a.get('title',''))[:65]}</td>
          <td style="padding:6px 10px;border-bottom:1px solid #f5f5f5;color:#888;font-size:11px">{a.get('source','')[:20]}</td>
          <td style="padding:6px 10px;border-bottom:1px solid #f5f5f5;font-size:11px">
            {'<span style="color:#9333ea;font-weight:700">0-DAY</span>' if a.get('zeroDay') else ''}
            {'<span style="color:#15803d">OEM</span>' if a.get('isOEM') else ''}
          </td>
        </tr>""" for a in top)
        more = f'<tr><td colspan="4" style="padding:6px 10px;color:#aaa;font-size:11px">+{len(items)-8} more {sev} advisories</td></tr>' if len(items)>8 else ""
        return f"""
        <h3 style="color:{color};font-size:14px;margin:20px 0 8px;padding-bottom:4px;border-bottom:2px solid {color}22">
          {sev} ({len(items)})
        </h3>
        <table style="width:100%;border-collapse:collapse">
          <thead><tr style="background:#f8f8f8">
            <th style="padding:6px 10px;text-align:left;font-size:10px;color:#999;text-transform:uppercase">CVE / ID</th>
            <th style="padding:6px 10px;text-align:left;font-size:10px;color:#999;text-transform:uppercase">Title</th>
            <th style="padding:6px 10px;text-align:left;font-size:10px;color:#999;text-transform:uppercase">Source</th>
            <th style="padding:6px 10px;text-align:left;font-size:10px;color:#999;text-transform:uppercase">Flags</th>
          </tr></thead>
          <tbody>{rows}{more}</tbody>
        </table>"""

    week_label = week_start or datetime.now(timezone.utc).strftime("Week of %d %b %Y")
    html = f"""<!DOCTYPE html><html><body style="font-family:Inter,sans-serif;background:#f5f5f5;padding:20px;color:#1a1a1a">
    <div style="max-width:700px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08)">
      <!-- Header -->
      <div style="background:#0a1e50;padding:24px 28px;display:flex;align-items:center;gap:16px">
        <div style="background:#00C9B1;width:48px;height:30px;border-radius:15px;display:flex;align-items:center;justify-content:center">
          <span style="color:#0a1e50;font-weight:800;font-size:14px">C</span>
        </div>
        <div>
          <h1 style="color:#fff;margin:0;font-size:18px;font-weight:700">Weekly Security Advisory Summary</h1>
          <p style="color:#94a3b8;margin:3px 0 0;font-size:12px">{week_label} · Concentrix GSE SOC Intelligence</p>
        </div>
      </div>
      <!-- KPI Strip -->
      <div style="display:flex;border-bottom:1px solid #f0f0f0">
        {''.join(f'<div style="flex:1;padding:14px 10px;text-align:center;border-right:1px solid #f5f5f5"><div style="font-size:22px;font-weight:800;color:{c}">{v}</div><div style="font-size:10px;color:#aaa;font-weight:500;text-transform:uppercase;margin-top:2px">{l}</div></div>'
          for l,v,c in [
            ("Total", total, "#444"),
            ("Critical", len(by_sev["Critical"]), "#dc2626"),
            ("High", len(by_sev["High"]), "#ea580c"),
            ("Zero-Days", len(zero_days), "#9333ea"),
            ("OEM Direct", len(oem_items), "#15803d"),
          ])}
      </div>
      <!-- Sections -->
      <div style="padding:20px 28px">
        {sev_section("Critical", by_sev["Critical"], "#dc2626")}
        {sev_section("High", by_sev["High"], "#ea580c")}
        {sev_section("Medium", by_sev["Medium"], "#ca8a04")}
        {sev_section("Low", by_sev["Low"], "#16a34a")}
        <!-- CTA -->
        <div style="margin-top:24px;padding:16px;background:#f8f8f8;border-radius:8px;text-align:center">
          <a href="https://ssipankajsingh.github.io/security-advisory-dashboard/"
             style="background:#c0392b;color:#fff;padding:10px 28px;border-radius:6px;text-decoration:none;font-weight:600;font-size:13px">
            Open Full Dashboard →
          </a>
        </div>
      </div>
      <div style="background:#f8f8f8;padding:12px 28px;text-align:center;font-size:11px;color:#aaa">
        Concentrix GSE · Security Advisory Intelligence · Auto-generated Weekly Report
      </div>
    </div></body></html>"""

    if not SENDGRID_API_KEY:
        return jsonify({"error":"SendGrid not configured","preview":html[:500]}), 400

    payload = {
        "personalizations": [{"to": [{"email": to_email}]}],
        "from": {"email": from_email or "security-reports@concentrix.com", "name": sender_name},
        "subject": f"📊 Weekly Security Advisory Summary — {week_label} ({total} advisories, {len(by_sev['Critical'])} Critical)",
        "content": [{"type":"text/html","value":html}]
    }
    try:
        resp = requests.post("https://api.sendgrid.com/v3/mail/send",
            headers={"Authorization":f"Bearer {SENDGRID_API_KEY}","Content-Type":"application/json"},
            json=payload, timeout=15)
        if resp.status_code == 202:
            return jsonify({"success":True,"total":total,"critical":len(by_sev["Critical"]),"zero_days":len(zero_days)})
        return jsonify({"error":f"SendGrid HTTP {resp.status_code}","detail":resp.text[:200]}), 500
    except Exception as e:
        return jsonify({"error":str(e)}), 500


@app.route("/email-digest", methods=["POST"])
@require_auth
@require_full_access
def email_digest():
    if not SENDGRID_API_KEY: return jsonify({"error":"SendGrid not configured"}), 503
    data = request.get_json() or {}
    to   = data.get("to")
    if not to: return jsonify({"error":"Missing 'to'"}), 400
    from_email = data.get("from","secadvisory@yourdomain.com")
    try:
        all_adv   = fetch_all_advisories()
        html      = build_email_html(all_adv)
        zero_days = [a for a in all_adv if a.get("zeroDay")]
        critical  = [a for a in all_adv if a.get("severity")=="Critical"]
        subject = (f"🚨 [URGENT] {len(zero_days)} Zero-Day(s) — Security Advisory Digest {datetime.now().strftime('%d/%m/%Y')}"
                   if zero_days else f"🛡️ Security Advisory Digest — {len(critical)} Critical, {datetime.now().strftime('%d/%m/%Y')}")
        sg = SendGridAPIClient(SENDGRID_API_KEY)
        sg.send(Mail(from_email=from_email, to_emails=to, subject=subject, html_content=html))
        log.info(f"[EMAIL] Sent to {to} — {len(all_adv)} advisories")
        return jsonify({"success":True,"sent":len(all_adv),"to":to})
    except Exception as e: log.error(f"[EMAIL] {e}"); return jsonify({"error":str(e)}), 500

# ─── TEAMS ────────────────────────────────────────────────────────────────────
def send_teams_card(webhook_url:str, advisories:list):
    critical  = [a for a in advisories if a.get("severity")=="Critical"]
    zero_days = [a for a in advisories if a.get("zeroDay")]
    high      = [a for a in advisories if a.get("severity")=="High"]
    today     = datetime.now().strftime("%A, %d %B %Y")
    top       = list({a["id"]:a for a in zero_days+critical}.values())[:8]
    facts     = [{"name":("🔴 0-DAY" if a.get("zeroDay") else "🟠 CRITICAL")+" — "+(a.get("source") or a.get("vendor") or ""),
                  "value":(a.get("title") or a.get("id") or "")[:100]+(f" ({a['cve']})" if a.get("cve") else "")} for a in top]
    payload = {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{
        "$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.4",
        "body":[
            {"type":"Container","style":"attention" if zero_days else "warning","items":[{"type":"ColumnSet","columns":[
                {"type":"Column","width":"auto","items":[{"type":"TextBlock","text":"🛡️","size":"ExtraLarge"}]},
                {"type":"Column","width":"stretch","items":[
                    {"type":"TextBlock","text":"Security Advisory Alert","weight":"Bolder","size":"Large","color":"Attention" if zero_days else "Warning"},
                    {"type":"TextBlock","text":"Concentrix Endpoint Security · "+today,"size":"Small","isSubtle":True,"spacing":"None"},
                ]},
            ]}]},
            {"type":"ColumnSet","columns":[
                {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":"**"+str(len(advisories))+"**\nTotal","wrap":True,"horizontalAlignment":"Center"}]},
                {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":"**"+str(len(critical))+"**\nCritical","wrap":True,"horizontalAlignment":"Center","color":"Attention"}]},
                {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":"**"+str(len(high))+"**\nHigh","wrap":True,"horizontalAlignment":"Center","color":"Warning"}]},
                {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":"**"+str(len(zero_days))+"**\nZero-Days","wrap":True,"horizontalAlignment":"Center","color":"Attention" if zero_days else "Default"}]},
            ]},
            *([ {"type":"Container","style":"emphasis","items":[
                {"type":"TextBlock","text":"⚠️ Immediate Action Required" if zero_days else "Top Critical Advisories","weight":"Bolder","size":"Medium"},
                {"type":"FactSet","facts":facts},
            ]}] if facts else []),
            {"type":"ActionSet","actions":[{"type":"Action.OpenUrl","title":"🔍 Open Dashboard",
                "url":"https://ssipankajsingh.github.io/security-advisory-dashboard/","style":"positive"}]},
        ],
    }}]}
    resp = requests.post(webhook_url, json=payload, timeout=10)
    return resp.status_code

@app.route("/handover-report", methods=["GET","POST"])
@require_auth
def handover_report_route():
    """On-demand shift handover report. Add ?send=true to also push to Teams (viewer role excluded)."""
    data   = request.get_json() or {}
    window = int(request.args.get("window", data.get("window_hours", 12)))
    report = generate_handover_report(window_hours=window)
    is_viewer = getattr(request, "access_role", "admin") == "viewer"
    if (request.args.get("send","false").lower()=="true" or data.get("send")) and TEAMS_WEBHOOK and not is_viewer:
        send_handover_teams_card(TEAMS_WEBHOOK, report)
    return jsonify({"success":True,"report":report})


@app.route("/teams-notify", methods=["POST"])
@require_auth
@require_full_access
def teams_notify():
    data = request.get_json() or {}
    webhook_url = data.get("webhookUrl") or TEAMS_WEBHOOK
    if not webhook_url: return jsonify({"error":"No webhook URL"}), 400
    try:
        all_adv = fetch_all_advisories()
        status  = send_teams_card(webhook_url, all_adv)
        return jsonify({"success":True,"sent":len(all_adv),
            "critical":len([a for a in all_adv if a.get("severity")=="Critical"]),
            "zeroDays":len([a for a in all_adv if a.get("zeroDay")])})
    except Exception as e: log.error(f"[TEAMS] {e}"); return jsonify({"error":str(e)}), 500

# ─── SCHEDULED JOBS ───────────────────────────────────────────────────────────
def generate_handover_report(window_hours: int = 12) -> dict:
    """Generate shift handover report covering last window_hours."""
    try:
        advisories = load_from_supabase() or []
        acks       = supa_get_acks()
        now        = datetime.now(timezone.utc)
        cutoff_iso = (now - timedelta(hours=window_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        SLA_LIMITS = {"Critical":24,"High":72,"Medium":168,"Low":720}

        new_adv   = [a for a in advisories if a.get("fetched_at","")>=cutoff_iso and a["id"] not in acks]
        new_crit  = [a for a in new_adv if a.get("severity")=="Critical" or a.get("zeroDay")]

        sla_overdue = []
        for a in advisories:
            st = acks.get(a["id"],{}).get("status","")
            if st in ("Patched","Accepted Risk","False Positive"): continue
            limit_h = SLA_LIMITS.get(a.get("severity","Medium"), 168)
            try:
                pub = datetime.fromisoformat(a.get("published","").replace("Z","+00:00"))
                if pub.tzinfo is None: pub = pub.replace(tzinfo=timezone.utc)
                age_h = (now - pub).total_seconds()/3600
                if age_h > limit_h:
                    sla_overdue.append({**a,"overdue_h":round(age_h-limit_h)})
            except: pass
        sla_overdue.sort(key=lambda x:x.get("overdue_h",0),reverse=True)

        actioned = {aid:ack for aid,ack in acks.items() if ack.get("at","")>=cutoff_iso}
        patched  = {aid:ack for aid,ack in actioned.items() if ack.get("status") in ("Patched","Accepted Risk","False Positive")}

        team_load = {}
        for aid,ack in acks.items():
            m = ack.get("assigned_to","")
            if m and m!="Unassigned" and ack.get("status") not in ("Patched","Accepted Risk","False Positive"):
                team_load[m] = team_load.get(m,0)+1

        return {"window_hours":window_hours,"generated_at":now.isoformat(),
                "new_total":len(new_adv),"new_critical":len(new_crit),
                "new_critical_items":new_crit[:5],"sla_overdue":len(sla_overdue),
                "sla_overdue_items":sla_overdue[:5],"actioned":len(actioned),
                "patched":len(patched),"team_load":team_load}
    except Exception as e:
        log.error(f"[HANDOVER] {e}"); return {}


def send_handover_teams_card(webhook_url:str, report:dict):
    """Send shift handover Adaptive Card to Teams."""
    if not webhook_url or not report: return
    now_ist  = datetime.now(timezone(timedelta(hours=5,minutes=30)))
    time_str = now_ist.strftime("%d %b %Y, %I:%M %p IST")
    window   = report.get("window_hours",12)
    has_urgency = report.get("new_critical",0)>0 or report.get("sla_overdue",0)>0

    new_facts = [{"name":f"{'🔴 0-DAY' if a.get('zeroDay') else '🟠 CRIT'} — {a.get('source','')}",
                  "value":(a.get("title") or a.get("id",""))[:80]}
                 for a in report.get("new_critical_items",[])]
    overdue_facts = [{"name":f"⏰ {a.get('severity','')} — {(a.get('title') or a.get('id',''))[:55]}",
                      "value":f"Overdue {a.get('overdue_h',0)}h | {a.get('source','')}"}
                     for a in report.get("sla_overdue_items",[])]
    team_facts = [{"name":f"👤 {m}","value":f"{cnt} open"} for m,cnt in report.get("team_load",{}).items()]

    body = [
        {"type":"Container","style":"attention" if has_urgency else "good","items":[{"type":"ColumnSet","columns":[
            {"type":"Column","width":"auto","items":[{"type":"TextBlock","text":"🔄","size":"ExtraLarge"}]},
            {"type":"Column","width":"stretch","items":[
                {"type":"TextBlock","text":"Shift Handover Report","weight":"Bolder","size":"Large",
                 "color":"Attention" if has_urgency else "Good"},
                {"type":"TextBlock","text":f"Concentrix GSE SOC · {time_str}","size":"Small","isSubtle":True,"spacing":"None"},
            ]},
        ]}]},
        {"type":"ColumnSet","columns":[
            {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":f"**{report.get('new_total',0)}**\nNew ({window}h)","wrap":True,"horizontalAlignment":"Center"}]},
            {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":f"**{report.get('new_critical',0)}**\nNew Critical","wrap":True,"horizontalAlignment":"Center","color":"Attention" if report.get("new_critical",0) else "Default"}]},
            {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":f"**{report.get('sla_overdue',0)}**\nSLA Overdue","wrap":True,"horizontalAlignment":"Center","color":"Attention" if report.get("sla_overdue",0) else "Default"}]},
            {"type":"Column","width":"stretch","items":[{"type":"TextBlock","text":f"**{report.get('actioned',0)}**\nActioned","wrap":True,"horizontalAlignment":"Center","color":"Good" if report.get("actioned",0) else "Default"}]},
        ]},
    ]
    if new_facts: body.append({"type":"Container","style":"emphasis","items":[
        {"type":"TextBlock","text":f"🚨 New Critical / Zero-Day (last {window}h)","weight":"Bolder","size":"Medium"},
        {"type":"FactSet","facts":new_facts}]})
    if overdue_facts: body.append({"type":"Container","style":"attention","items":[
        {"type":"TextBlock","text":"⏰ SLA Overdue — Needs Immediate Attention","weight":"Bolder","size":"Medium"},
        {"type":"FactSet","facts":overdue_facts}]})
    if team_facts: body.append({"type":"Container","style":"emphasis","items":[
        {"type":"TextBlock","text":"👥 Team Open Workload","weight":"Bolder","size":"Medium"},
        {"type":"FactSet","facts":team_facts}]})
    body.append({"type":"ActionSet","actions":[{"type":"Action.OpenUrl","title":"🔍 Open Dashboard",
        "url":"https://ssipankajsingh.github.io/security-advisory-dashboard/","style":"positive"}]})

    payload = {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{
        "$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.4","body":body}}]}
    try:
        r = requests.post(webhook_url, json=payload, timeout=10)
        log.info(f"[HANDOVER] Teams: {r.status_code}")
    except Exception as e: log.error(f"[HANDOVER] Teams failed: {e}")


def _send_handover_email(report:dict):
    """Send handover report as HTML email via SendGrid."""
    try:
        from sendgrid.helpers.mail import Mail
        import sendgrid as sg_module
        now_ist  = datetime.now(timezone(timedelta(hours=5,minutes=30)))
        subject  = f"[GSE SOC] Shift Handover — {now_ist.strftime('%d %b %Y %I:%M %p IST')}"
        window   = report.get("window_hours",12)

        def rows_html(items, fmt):
            return "".join(fmt(a) for a in items)

        crit_rows = rows_html(report.get("new_critical_items",[]),
            lambda a: f"<tr><td style='padding:5px 10px'><b style='color:#dc2626'>{'0-DAY' if a.get('zeroDay') else 'CRIT'}</b></td>"
                      f"<td style='padding:5px 10px;font-size:12px'>{(a.get('title') or a.get('id',''))[:80]}</td>"
                      f"<td style='padding:5px 10px;font-size:11px;color:#888'>{a.get('source','')}</td></tr>")
        over_rows = rows_html(report.get("sla_overdue_items",[]),
            lambda a: f"<tr><td style='padding:5px 10px;font-size:12px'>{(a.get('title') or a.get('id',''))[:70]}</td>"
                      f"<td style='padding:5px 10px;font-size:11px;color:#dc2626;font-weight:600'>{a.get('overdue_h',0)}h overdue</td>"
                      f"<td style='padding:5px 10px;font-size:11px'>{a.get('severity','')}</td></tr>")
        team_rows = rows_html(list(report.get("team_load",{}).items()),
            lambda kv: f"<tr><td style='padding:5px 10px'>{kv[0]}</td><td style='padding:5px 10px;font-weight:600'>{kv[1]}</td></tr>")

        html = f"""<div style='font-family:Arial,sans-serif;max-width:620px;margin:0 auto'>
<div style='background:#0a1e50;padding:18px 20px;border-radius:8px 8px 0 0'>
  <h2 style='color:#fff;margin:0;font-size:17px'>🔄 Shift Handover Report</h2>
  <p style='color:rgba(255,255,255,0.65);margin:4px 0 0;font-size:11px'>Concentrix GSE SOC · {now_ist.strftime('%d %b %Y, %I:%M %p IST')} · Last {window}h</p>
</div>
<table width='100%' style='background:#f8f9fa;border-collapse:collapse'>
  <tr>
    <td align='center' style='padding:14px'><div style='font-size:26px;font-weight:700'>{report.get("new_total",0)}</div><div style='font-size:10px;color:#888'>New</div></td>
    <td align='center' style='padding:14px'><div style='font-size:26px;font-weight:700;color:#dc2626'>{report.get("new_critical",0)}</div><div style='font-size:10px;color:#888'>New Critical</div></td>
    <td align='center' style='padding:14px'><div style='font-size:26px;font-weight:700;color:#dc2626'>{report.get("sla_overdue",0)}</div><div style='font-size:10px;color:#888'>SLA Overdue</div></td>
    <td align='center' style='padding:14px'><div style='font-size:26px;font-weight:700;color:#16a34a'>{report.get("actioned",0)}</div><div style='font-size:10px;color:#888'>Actioned</div></td>
  </tr>
</table>
{"<h3 style='padding:10px 16px 4px;margin:0;font-size:13px'>🚨 New Critical / Zero-Day</h3><table width='100%'>"+crit_rows+"</table>" if crit_rows else ""}
{"<h3 style='padding:10px 16px 4px;margin:0;font-size:13px'>⏰ SLA Overdue</h3><table width='100%'>"+over_rows+"</table>" if over_rows else ""}
{"<h3 style='padding:10px 16px 4px;margin:0;font-size:13px'>👥 Team Workload</h3><table width='100%'>"+team_rows+"</table>" if team_rows else ""}
<div style='padding:16px;text-align:center;border-top:1px solid #e5e5e5'>
  <a href='https://ssipankajsingh.github.io/security-advisory-dashboard/' style='background:#c0392b;color:#fff;padding:9px 22px;border-radius:5px;text-decoration:none;font-size:13px;font-weight:600'>Open Dashboard →</a>
</div></div>"""

        client = sg_module.SendGridAPIClient(api_key=SENDGRID_API_KEY)
        msg = Mail(from_email=SENDER_EMAIL or "soc@concentrix.com",
                   to_emails=DIGEST_EMAIL, subject=subject, html_content=html)
        client.send(msg)
        log.info("[HANDOVER] Email sent")
    except Exception as e: log.error(f"[HANDOVER] Email: {e}")


def scheduled_morning():
    """
    08:00 IST — Single combined morning email:
    Daily Digest (new advisories) + Handover Report (SLA status, team workload).
    Replaces separate scheduled_email + scheduled_handover at 08:00.
    """
    if not (SENDGRID_API_KEY and DIGEST_EMAIL): return
    log.info("[CRON] Running combined morning digest + handover...")
    try:
        # Get handover report data
        report = generate_handover_report(window_hours=12)
        now_ist = datetime.now(timezone(timedelta(hours=5, minutes=30)))
        date_str = now_ist.strftime("%A, %d %B %Y")
        window = report.get("window_hours", 12)

        # Fetch advisories for digest section
        advisories = load_from_supabase() or []
        critical  = [a for a in advisories if a.get("severity") == "Critical"]
        high      = [a for a in advisories if a.get("severity") == "High"]
        zero_days = [a for a in advisories if a.get("zeroDay")]
        top5 = sorted(
            [a for a in advisories if a.get("severity") in ("Critical","High") or a.get("zeroDay")],
            key=lambda a: (0 if a.get("zeroDay") else 1, 0 if a.get("severity")=="Critical" else 1)
        )[:6]

        # Build top advisories rows
        top_rows = "".join(f"""<tr>
          <td style='padding:6px 10px;border-bottom:1px solid #f5f5f5'>
            <span style='background:{"#7c3aed" if a.get("zeroDay") else "#dc2626" if a.get("severity")=="Critical" else "#ea580c"};color:#fff;border-radius:3px;padding:1px 6px;font-size:11px;font-weight:700'>
              {"0-DAY" if a.get("zeroDay") else a.get("severity","?")}
            </span>
          </td>
          <td style='padding:6px 10px;border-bottom:1px solid #f5f5f5;font-weight:600;font-size:12px'>{a.get("cve") or a.get("id","")[:40]}</td>
          <td style='padding:6px 10px;border-bottom:1px solid #f5f5f5;color:#555;font-size:12px'>{(a.get("title",""))[:65]}</td>
          <td style='padding:6px 10px;border-bottom:1px solid #f5f5f5;color:#888;font-size:11px'>{a.get("source","")}</td>
        </tr>""" for a in top5)

        # Build SLA overdue rows
        overdue_rows = "".join(f"""<tr>
          <td style='padding:5px 10px;border-bottom:1px solid #f5f5f5;font-size:12px'>{(a.get("title") or a.get("id",""))[:60]}</td>
          <td style='padding:5px 10px;border-bottom:1px solid #f5f5f5;font-size:11px;color:#dc2626;font-weight:600'>{a.get("overdue_h",0)}h overdue</td>
          <td style='padding:5px 10px;border-bottom:1px solid #f5f5f5;font-size:11px'>{a.get("severity","")}</td>
        </tr>""" for a in report.get("sla_overdue_items",[]))

        # Build team workload rows
        team_rows = "".join(f"""<tr>
          <td style='padding:5px 10px;font-size:12px'>👤 {m}</td>
          <td style='padding:5px 10px;font-size:12px;font-weight:600'>{cnt} open</td>
        </tr>""" for m, cnt in report.get("team_load",{}).items())

        has_urgent = report.get("sla_overdue",0) > 0 or report.get("new_critical",0) > 0
        subject = (f"🚨 [URGENT] {len(zero_days)} Zero-Day(s) — Security Advisory Digest {now_ist.strftime('%d/%m/%Y')}"
                   if zero_days else
                   f"🔴 Security Advisory Digest — {len(critical)} Critical · {date_str}")

        html = f"""<!DOCTYPE html><html><body style='font-family:Inter,Arial,sans-serif;background:#f5f5f5;padding:20px;margin:0'>
<div style='max-width:680px;margin:0 auto;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.08)'>

  <!-- Header -->
  <div style='background:linear-gradient(135deg,#0a1e50,#1a3a7a);padding:22px 28px'>
    <h1 style='color:#fff;margin:0;font-size:20px'>🛡 Security Advisory Daily Digest</h1>
    <p style='color:rgba(255,255,255,0.7);margin:5px 0 0;font-size:13px'>Concentrix Endpoint Security — {date_str}</p>
  </div>

  <!-- Today's Stats -->
  <table width='100%' style='border-collapse:collapse;background:#f8f9fa'>
    <tr>
      <td align='center' style='padding:16px 8px'><div style='font-size:28px;font-weight:700'>{len(advisories)}</div><div style='font-size:11px;color:#888;margin-top:2px'>Total</div></td>
      <td align='center' style='padding:16px 8px'><div style='font-size:28px;font-weight:700;color:#dc2626'>{len(critical)}</div><div style='font-size:11px;color:#888;margin-top:2px'>Critical</div></td>
      <td align='center' style='padding:16px 8px'><div style='font-size:28px;font-weight:700;color:#ea580c'>{len(high)}</div><div style='font-size:11px;color:#888;margin-top:2px'>High</div></td>
      <td align='center' style='padding:16px 8px'><div style='font-size:28px;font-weight:700;color:#7c3aed'>{len(zero_days)}</div><div style='font-size:11px;color:#888;margin-top:2px'>Zero-Days</div></td>
      <td align='center' style='padding:16px 8px'><div style='font-size:28px;font-weight:700;{"color:#dc2626" if report.get("sla_overdue",0) else "color:#16a34a"}'>{report.get("sla_overdue",0)}</div><div style='font-size:11px;color:#888;margin-top:2px'>SLA Overdue</div></td>
    </tr>
  </table>

  <!-- Last 12h Activity -->
  <div style='padding:16px 24px 8px;border-top:1px solid #f0f0f0'>
    <h3 style='font-size:13px;margin:0 0 8px;color:#444'>📊 Last {window}h Activity</h3>
    <table width='100%' style='border-collapse:collapse;font-size:12px'>
      <tr><td style='padding:3px 0;color:#888'>New advisories</td><td style='padding:3px 0;font-weight:600'>{report.get("new_total",0)}</td>
          <td style='padding:3px 0;color:#888'>New Critical/0-Day</td><td style='padding:3px 0;font-weight:600;color:#dc2626'>{report.get("new_critical",0)}</td></tr>
      <tr><td style='padding:3px 0;color:#888'>Actioned by team</td><td style='padding:3px 0;font-weight:600;color:#16a34a'>{report.get("actioned",0)}</td>
          <td style='padding:3px 0;color:#888'>Patched/Closed</td><td style='padding:3px 0;font-weight:600;color:#16a34a'>{report.get("patched",0)}</td></tr>
    </table>
  </div>

  {"<!-- Top Advisories --><div style='padding:8px 24px 12px'><h3 style='font-size:13px;margin:0 0 8px;color:#444'>🔴 Top Critical / Zero-Day</h3><table width=100% style=border-collapse:collapse><thead><tr style=background:#f8f8f8><th style=padding:7px 10px;text-align:left;color:#888;font-size:11px>Sev</th><th style=padding:7px 10px;text-align:left;color:#888;font-size:11px>CVE</th><th style=padding:7px 10px;text-align:left;color:#888;font-size:11px>Title</th><th style=padding:7px 10px;text-align:left;color:#888;font-size:11px>Source</th></tr></thead><tbody>" + top_rows + "</tbody></table></div>" if top_rows else ""}

  {"<!-- SLA Overdue --><div style='padding:8px 24px 12px;background:#fff8f8'><h3 style='font-size:13px;margin:0 0 8px;color:#dc2626'>⏰ SLA Overdue — Immediate Action Required</h3><table width=100% style=border-collapse:collapse>" + overdue_rows + "</table></div>" if overdue_rows else ""}

  {"<!-- Team Workload --><div style='padding:8px 24px 12px'><h3 style='font-size:13px;margin:0 0 8px;color:#444'>👥 Team Open Workload</h3><table width=100%>" + team_rows + "</table></div>" if team_rows else ""}

  <!-- CTA -->
  <div style='padding:20px 24px;text-align:center;border-top:1px solid #f0f0f0'>
    <a href='https://ssipankajsingh.github.io/security-advisory-dashboard/' style='background:#c0392b;color:#fff;padding:11px 28px;border-radius:6px;text-decoration:none;font-weight:600;font-size:13px'>Open Dashboard →</a>
  </div>
  <div style='background:#f8f8f8;padding:10px 24px;text-align:center;font-size:11px;color:#aaa'>
    Concentrix GSE · Security Advisory Platform · {now_ist.strftime("%d %b %Y %I:%M %p IST")}
  </div>
</div></body></html>"""

        import sendgrid as sg_module
        client = sg_module.SendGridAPIClient(api_key=SENDGRID_API_KEY)
        msg = Mail(from_email=SENDER_EMAIL or "soc@concentrix.com",
                   to_emails=DIGEST_EMAIL, subject=subject, html_content=html)
        client.send(msg)
        log.info(f"[CRON] Morning digest sent: {len(advisories)} total, {len(critical)} critical, {report.get('sla_overdue',0)} overdue")
    except Exception as e:
        log.error(f"[CRON] Morning digest: {e}")


def scheduled_handover():
    """20:00 IST — Evening handover only (Teams card + email)."""
    log.info("[CRON] Running evening handover report...")
    try:
        report = generate_handover_report(window_hours=12)
        if TEAMS_WEBHOOK: send_handover_teams_card(TEAMS_WEBHOOK, report)
        if SENDGRID_API_KEY and DIGEST_EMAIL: _send_handover_email(report)
        log.info(f"[CRON] Evening handover done: {report.get('new_total',0)} new, {report.get('sla_overdue',0)} overdue")
    except Exception as e: log.error(f"[CRON] Evening handover: {e}")


def scheduled_email():
    """Kept for backward compatibility — now calls scheduled_morning."""
    scheduled_morning()

def scheduled_teams():
    if not TEAMS_WEBHOOK: return
    log.info("[CRON] Running Teams notification...")
    try: send_teams_card(TEAMS_WEBHOOK, fetch_all_advisories()); log.info("[CRON] Teams sent")
    except Exception as e: log.error(f"[CRON] Teams: {e}")

def is_patch_tuesday() -> bool:
    """True if today is the 2nd Tuesday of the month."""
    now = datetime.now()
    if now.weekday() != 1: return False  # Not Tuesday
    return 8 <= now.day <= 14

def scheduled_patch_tuesday():
    """Special Microsoft-only digest on Patch Tuesday."""
    if not is_patch_tuesday(): return
    if not (SENDGRID_API_KEY and DIGEST_EMAIL): return
    log.info("[CRON] Patch Tuesday digest running...")
    try:
        all_adv  = fetch_all_advisories()
        ms_adv   = [a for a in all_adv if "microsoft" in a.get("source","").lower() or "msrc" in a.get("source","").lower()]
        if not ms_adv: return
        html = build_email_html(ms_adv)
        subject = f"🪟 Patch Tuesday — {len(ms_adv)} Microsoft Advisories — {datetime.now().strftime('%d/%m/%Y')}"
        sg = SendGridAPIClient(SENDGRID_API_KEY)
        sg.send(Mail(from_email="secadvisory@yourdomain.com", to_emails=DIGEST_EMAIL, subject=subject, html_content=html))
        log.info(f"[CRON] Patch Tuesday digest sent — {len(ms_adv)} MS advisories")
    except Exception as e: log.error(f"[CRON] Patch Tuesday: {e}")

# ─── FETCH-NOW ENDPOINT (for cron-job.org external trigger) ──────────────────
_fetch_in_progress = threading.Event()

def _background_fetch_and_cache():
    """Run a full feed fetch and save to Supabase. Called from /fetch-now."""
    if _fetch_in_progress.is_set():
        log.info("[FETCH-NOW] Already in progress — skipping duplicate trigger")
        return
    _fetch_in_progress.set()
    try:
        log.info("[FETCH-NOW] Starting background fetch triggered by cron-job.org")
        advisories = fetch_all_advisories()
        if SUPABASE_URL and advisories:
            supa_save_advisory_cache(advisories)
            log.info(f"[FETCH-NOW] ✅ Fetched {len(advisories)} advisories and saved to cache")
        else:
            log.warning("[FETCH-NOW] No advisories fetched or Supabase not configured")
    except Exception as e:
        log.error(f"[FETCH-NOW] ❌ Error: {e}")
    finally:
        _fetch_in_progress.clear()
        _release_memory()

@app.route("/repair-severity", methods=["GET","POST"])
def repair_severity():
    """
    One-time repair: re-queries NVD for all Supabase rows where severity=Critical
    but cvss < 7.0. Corrects severity based on actual NVD score.
    Protected by ACCESS_CODE (same as the main dashboard).

    Usage:
      GET /repair-severity?code=<ACCESS_CODE>
      Returns JSON with corrected count and details.
    """
    provided = request.args.get("code","") or request.headers.get("X-Access-Code","")
    if provided != ACCESS_CODE:
        return jsonify({"error": "Unauthorised"}), 403

    if not (SUPABASE_URL and SUPABASE_KEY):
        return jsonify({"error": "Supabase not configured"}), 500

    import time as _t

    # 1. Load all Critical rows from Supabase advisory_cache
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/advisory_cache",
            headers=supa_headers(),
            params={"severity": "eq.Critical", "select": "id,cve_id,cvss,data", "limit": 500},
            timeout=20)
        rows = r.json() if r.status_code == 200 else []
    except Exception as e:
        return jsonify({"error": f"Supabase load failed: {e}"}), 500

    # 2. Filter to rows with cvss < 7.0 (misclassified)
    candidates = []
    for row in rows:
        try:
            cvss = float(row.get("cvss") or 0)
        except (ValueError, TypeError):
            cvss = 0
        cve_id = (row.get("cve_id") or "").strip()
        if cvss > 0 and cvss < 7.0 and cve_id.startswith("CVE-"):
            candidates.append({"id": row["id"], "cve_id": cve_id, "cvss": cvss, "data": row.get("data",{})})

    log.info(f"[REPAIR-SEV] Found {len(candidates)} Critical rows with CVSS < 7.0 to check")

    corrected = []
    skipped = []
    errors = []

    SEV_MAP = {(9.0, 10.1): "Critical", (7.0, 9.0): "High",
               (4.0, 7.0): "Medium", (0.1, 4.0): "Low"}

    for item in candidates[:100]:  # cap at 100 per run
        cve_id = item["cve_id"]
        try:
            resp = requests.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve_id}, timeout=12,
                headers={"User-Agent": "SecurityAdvisoryProxy/2.0"})
            if resp.status_code != 200:
                skipped.append(cve_id); _t.sleep(0.65); continue
            nvd_data = resp.json().get("vulnerabilities", [])
            if not nvd_data:
                skipped.append(cve_id); _t.sleep(0.65); continue

            cve_data = nvd_data[0].get("cve", {})
            # Extract NVD CVSS v3 score
            nvd_cvss = None; nvd_sev = None
            for metric_key in ("cvssMetricV31","cvssMetricV30"):
                metrics = cve_data.get("metrics",{}).get(metric_key,[])
                for m in metrics:
                    if m.get("type") in ("Primary","Secondary"):
                        nvd_cvss = m.get("cvssData",{}).get("baseScore")
                        nvd_sev  = m.get("cvssData",{}).get("baseSeverity","").capitalize()
                        break
                if nvd_cvss: break

            if not nvd_cvss:
                skipped.append(cve_id); _t.sleep(0.65); continue

            # Calculate correct severity from NVD score
            correct_sev = nvd_sev
            if not correct_sev:
                for (lo, hi), s in SEV_MAP.items():
                    if lo <= nvd_cvss < hi: correct_sev = s; break

            if correct_sev and correct_sev != "Critical":
                # Update Supabase row: severity column + data blob
                data = item["data"] or {}
                data["severity"] = correct_sev
                data["severity_corrected_by_nvd"] = True
                data["_nvd_queried"] = True
                data["cvss"] = nvd_cvss

                patch_r = requests.patch(
                    f"{SUPABASE_URL}/rest/v1/advisory_cache?id=eq.{item['id']}",
                    headers={**supa_headers(), "Prefer": "return=minimal"},
                    json={"severity": correct_sev, "cvss": nvd_cvss, "data": data},
                    timeout=10)
                if patch_r.status_code in (200, 204):
                    corrected.append({"cve": cve_id, "old": "Critical",
                                      "new": correct_sev, "cvss": nvd_cvss})
                    log.info(f"[REPAIR-SEV] ✅ {cve_id}: Critical → {correct_sev} (CVSS {nvd_cvss})")
                else:
                    errors.append(f"{cve_id}: patch failed {patch_r.status_code}")
            else:
                # NVD also says Critical — mark as queried so it stops reappearing
                skipped.append(cve_id)
                data = item["data"] or {}
                data["_nvd_queried"] = True
                requests.patch(
                    f"{SUPABASE_URL}/rest/v1/advisory_cache?id=eq.{item['id']}",
                    headers={**supa_headers(), "Prefer": "return=minimal"},
                    json={"data": data}, timeout=10)

        except Exception as e:
            errors.append(f"{cve_id}: {e}")
        _t.sleep(0.7)  # NVD free tier rate limit

    return jsonify({
        "status": "complete",
        "candidates": len(candidates),
        "corrected": len(corrected),
        "skipped": len(skipped),
        "errors": len(errors),
        "corrections": corrected,
        "error_details": errors[:10],
    })


# /apply-grants removed: it granted anon full DML on every table (and failed on
# tables without an _id_seq). One-time grants now live in supabase/grants.sql —
# run it in the Supabase SQL Editor.


@app.route("/create-indexes", methods=["GET"])
def create_indexes():
    """
    One-time endpoint: creates performance indexes on advisory_cache via Supabase RPC.
    Run once after deploy: /create-indexes?code=<ACCESS_CODE>
    Safe to run multiple times (IF NOT EXISTS).
    """
    provided = request.args.get("code","") or request.headers.get("X-Access-Code","")
    if provided != ACCESS_CODE:
        return jsonify({"error":"Unauthorised"}), 403
    if not (SUPABASE_URL and SUPABASE_KEY):
        return jsonify({"error":"Supabase not configured"}), 500

    indexes = [
        ("idx_advisory_severity_pub",
         "CREATE INDEX IF NOT EXISTS idx_advisory_severity_pub ON advisory_cache(severity, published DESC)"),
        ("idx_advisory_is_kev",
         "CREATE INDEX IF NOT EXISTS idx_advisory_is_kev ON advisory_cache(is_kev) WHERE is_kev = true"),
        ("idx_advisory_is_zero_day",
         "CREATE INDEX IF NOT EXISTS idx_advisory_is_zero_day ON advisory_cache(is_zero_day) WHERE is_zero_day = true"),
        ("idx_advisory_source",
         "CREATE INDEX IF NOT EXISTS idx_advisory_source ON advisory_cache(source)"),
        ("idx_advisory_published",
         "CREATE INDEX IF NOT EXISTS idx_advisory_published ON advisory_cache(published DESC)"),
        ("idx_advisory_is_archived",
         "CREATE INDEX IF NOT EXISTS idx_advisory_is_archived ON advisory_cache(is_archived, published DESC)"),
    ]

    results = {}
    for name, sql in indexes:
        try:
            r = requests.post(
                f"{SUPABASE_URL}/rest/v1/rpc/exec_sql",
                headers={**supa_headers(), "Content-Type":"application/json"},
                json={"query": sql}, timeout=15)
            results[name] = "✅ created" if r.status_code in (200,201,204) else f"⚠️ {r.status_code}: {r.text[:100]}"
        except Exception as e:
            results[name] = f"❌ {e}"

    return jsonify({"status":"complete","indexes":results})


@app.route("/trigger-morning", methods=["GET","POST"])
def trigger_morning():
    """
    External cron trigger for the 08:00 IST morning digest + Teams card.
    Call this from cron-job.org at 02:30 UTC (= 08:00 IST) every day.
    Protected by CRON_SECRET — same secret used for /fetch-now.

    cron-job.org setup:
      URL: https://security-advisory-proxy-docker.onrender.com/trigger-morning?secret=YOUR_SECRET
      Schedule: Every day at 02:30 UTC
      Method: GET

    This endpoint ensures the digest fires even when Render has spun down overnight.
    The HTTP request itself wakes the server before the job runs.
    """
    if not CRON_SECRET:
        return jsonify({"error": "CRON_SECRET not configured"}), 403
    provided = (request.args.get("secret","") or
                request.headers.get("X-Cron-Secret",""))
    if provided != CRON_SECRET:
        return jsonify({"error": "Unauthorised"}), 403

    log.info("[TRIGGER] /trigger-morning called — running morning digest")
    import threading
    def _run():
        try:
            scheduled_morning()
            scheduled_teams()
        except Exception as e:
            log.error(f"[TRIGGER] Morning digest error: {e}")
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "morning digest triggered", "time_utc": datetime.now(timezone.utc).isoformat()})


@app.route("/trigger-evening", methods=["GET","POST"])
def trigger_evening():
    """
    External cron trigger for the 20:00 IST evening handover.
    Call this from cron-job.org at 14:30 UTC (= 20:00 IST) every day.
    Protected by CRON_SECRET.

    cron-job.org setup:
      URL: https://security-advisory-proxy-docker.onrender.com/trigger-evening?secret=YOUR_SECRET
      Schedule: Every day at 14:30 UTC
      Method: GET
    """
    if not CRON_SECRET:
        return jsonify({"error": "CRON_SECRET not configured"}), 403
    provided = (request.args.get("secret","") or
                request.headers.get("X-Cron-Secret",""))
    if provided != CRON_SECRET:
        return jsonify({"error": "Unauthorised"}), 403

    log.info("[TRIGGER] /trigger-evening called — running evening handover")
    import threading
    def _run():
        try:
            scheduled_handover()
        except Exception as e:
            log.error(f"[TRIGGER] Evening handover error: {e}")
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "evening handover triggered", "time_utc": datetime.now(timezone.utc).isoformat()})


@app.route("/fetch-now", methods=["GET","POST"])
def fetch_now():
    """
    External cron trigger endpoint. Call this from cron-job.org every 30 minutes.
    Requires CRON_SECRET env var to match ?secret= query param or X-Cron-Secret header.
    If CRON_SECRET is not set, endpoint is disabled.

    cron-job.org setup:
      URL: https://security-advisory-proxy-docker.onrender.com/fetch-now?secret=YOUR_SECRET
      Schedule: Every 30 minutes
      Method: GET
    """
    if not CRON_SECRET:
        return jsonify({"error": "CRON_SECRET not configured — endpoint disabled"}), 403

    # Accept secret via query param or header
    provided = (request.args.get("secret","") or
                request.headers.get("X-Cron-Secret","") or
                (request.json or {}).get("secret",""))

    if provided != CRON_SECRET:
        log.warning(f"[FETCH-NOW] Unauthorized attempt from {request.remote_addr}")
        return jsonify({"error": "Unauthorized"}), 401

    # Fire-and-forget in background thread — return immediately so cron-job.org doesn't time out
    t = threading.Thread(target=_background_fetch_and_cache, daemon=True)
    t.start()

    return jsonify({
        "status": "accepted",
        "message": "Background fetch started",
        "in_progress": _fetch_in_progress.is_set()
    }), 202



# ══════════════════════════════════════════════════════════════════════════════
# PHASE 1 — PUBLIC API (v1) + MCP TOOL INTERFACE
# ══════════════════════════════════════════════════════════════════════════════
# Auth: X-API-Key header (uses same ACCESS_CODE for now — Phase 2 adds per-key DB)
# All routes versioned under /v1/ — safe to evolve without breaking consumers
# MCP endpoints allow AI interfaces to discover and call tools natively
# ──────────────────────────────────────────────────────────────────────────────

# ══════════════════════════════════════════════════════════════════════════════
# PHASE 2 — API KEY VALIDATION + RATE LIMITING
# ══════════════════════════════════════════════════════════════════════════════
# In-memory cache (no Redis needed — free tier compatible)
# Keys cached for 5 min, rate limit counters reset hourly
# Usage stats written to Supabase async (non-blocking)
# ──────────────────────────────────────────────────────────────────────────────

import secrets
import hashlib

# In-memory key cache: {key -> {name, tier, rate_limit, is_active, expires_at}}
_key_cache: dict = {}
_key_cache_ts: dict = {}          # key -> last_loaded_unix_ts
KEY_CACHE_TTL = 300               # 5 minutes

# In-memory rate limit counters: {key -> {count, window_start}}
_rate_counters: dict = {}
_rate_lock = threading.Lock()


def _load_api_key(key: str) -> dict | None:
    """Load key from in-memory cache or Supabase. Returns None if invalid."""
    now = time.time()
    # Cache hit
    if key in _key_cache and (now - _key_cache_ts.get(key, 0)) < KEY_CACHE_TTL:
        return _key_cache[key]
    # Cache miss — fetch from Supabase
    if not (SUPABASE_URL and SUPABASE_KEY):
        # Fallback: accept legacy ACCESS_CODE if Supabase unavailable
        if key == ACCESS_CODE:
            return {"name":"Internal","tier":"internal","rate_limit_per_hour":9999,"is_active":True}
        return None
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/api_keys?key=eq.{_pgq(key)}&is_active=eq.true&select=*",
            headers=supa_headers(), timeout=5)
        if r.status_code == 200 and r.json():
            row = r.json()[0]
            # Check expiry
            if row.get("expires_at"):
                exp = datetime.fromisoformat(row["expires_at"].replace("Z","+00:00"))
                if exp < datetime.now(timezone.utc):
                    _key_cache.pop(key, None)
                    return None
            _key_cache[key]    = row
            _key_cache_ts[key] = now
            return row
        # Not found — cache the miss briefly to avoid hammering Supabase
        _key_cache[key]    = None
        _key_cache_ts[key] = now
        return None
    except Exception as e:
        log.warning(f"[API-KEY] Supabase lookup failed: {e} — falling back to ACCESS_CODE check")
        if key == ACCESS_CODE:
            return {"name":"Internal (fallback)","tier":"internal","rate_limit_per_hour":9999,"is_active":True}
        return None


def _check_rate_limit(key: str, limit: int) -> tuple[bool, int, int]:
    """
    Check rate limit. Returns (allowed, current_count, limit).
    Window resets every hour. Thread-safe.
    """
    now = time.time()
    window_start = now - (now % 3600)  # top of current hour
    with _rate_lock:
        entry = _rate_counters.get(key, {"count": 0, "window_start": window_start})
        # New hour — reset counter
        if entry["window_start"] < window_start:
            entry = {"count": 0, "window_start": window_start}
        entry["count"] += 1
        _rate_counters[key] = entry
        return (entry["count"] <= limit, entry["count"], limit)


def _record_usage_async(key: str, endpoint: str):
    """Fire-and-forget: update last_used_at + total_requests in Supabase."""
    def _write():
        try:
            # Read current total then increment — no SQL trigger needed
            r = requests.get(
                f"{SUPABASE_URL}/rest/v1/api_keys?key=eq.{_pgq(key)}&select=total_requests",
                headers=supa_headers(), timeout=5)
            current = 0
            if r.status_code == 200 and r.json():
                current = r.json()[0].get("total_requests") or 0
            requests.patch(
                f"{SUPABASE_URL}/rest/v1/api_keys?key=eq.{_pgq(key)}",
                headers={**supa_headers(), "Prefer": "return=minimal"},
                json={"last_used_at": datetime.now(timezone.utc).isoformat(),
                      "total_requests": current + 1},
                timeout=5)
        except Exception:
            pass
    threading.Thread(target=_write, daemon=True).start()


def require_api_key(f):
    """
    Phase 2 API auth — full key validation + rate limiting.
    Accepts X-API-Key header or ?api_key= query param.
    Keys validated against Supabase api_keys table (5-min cache).
    Rate limits enforced per key per hour (in-memory, free tier compatible).
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        key = (request.headers.get("X-API-Key","") or
               request.args.get("api_key",""))
        if not key:
            return jsonify({
                "error":   "Unauthorized",
                "message": "API key required. Use X-API-Key header or ?api_key= param.",
                "docs":    "https://ssipankajsingh.github.io/security-advisory-dashboard/api-docs"
            }), 401

        key_data = _load_api_key(key)
        if not key_data:
            return jsonify({
                "error":   "Invalid API key",
                "message": "Key not found, inactive, or expired.",
                "docs":    "https://ssipankajsingh.github.io/security-advisory-dashboard/api-docs"
            }), 403

        # Rate limiting
        limit   = key_data.get("rate_limit_per_hour", 100)
        allowed, count, cap = _check_rate_limit(key, limit)
        if not allowed:
            return jsonify({
                "error":       "Rate limit exceeded",
                "limit":       cap,
                "used":        count,
                "resets_in":   f"{int(3600 - (time.time() % 3600))}s",
                "tier":        key_data.get("tier","standard"),
            }), 429

        # Attach key metadata to request context for use in route handlers
        request.api_key_data = key_data
        request.api_key      = key

        # Record usage async — non-blocking
        endpoint = request.endpoint or ""
        _record_usage_async(key, endpoint)

        # Add rate limit info to response headers
        resp = f(*args, **kwargs)
        if hasattr(resp, "headers"):
            resp.headers["X-RateLimit-Limit"]     = str(cap)
            resp.headers["X-RateLimit-Remaining"] = str(max(0, cap - count))
            resp.headers["X-API-Key-Name"]        = key_data.get("name","")
            resp.headers["X-API-Key-Tier"]        = key_data.get("tier","standard")
        return resp
    return decorated


def require_admin(f):
    """
    Admin-only protection for /admin/* routes.
    Requires BOTH the normal ACCESS_CODE (via require_auth) AND
    the ADMIN_PIN via X-Admin-Pin header or ?admin_pin= query param.
    Returns 403 if ADMIN_PIN env var is not set (fail-secure).
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if not ADMIN_PIN:
            return jsonify({
                "error":   "Admin access disabled",
                "message": "ADMIN_PIN environment variable is not configured on server."
            }), 403
        pin = (request.headers.get("X-Admin-Pin","") or
               request.args.get("admin_pin","") or
               (request.get_json(silent=True) or {}).get("admin_pin",""))
        if not pin or pin != ADMIN_PIN:
            return jsonify({
                "error":   "Admin PIN required",
                "message": "Provide your admin PIN via X-Admin-Pin header."
            }), 403
        return f(*args, **kwargs)
    return decorated


def _apply_advisory_filters(items: list, args) -> list:
    """Shared filter logic for /v1/advisories and /mcp/execute."""
    severity = args.get("severity","").strip()
    vendor   = args.get("vendor","").strip().lower()
    cve_id   = args.get("cve_id","").strip().upper()
    kev_only = args.get("kev","").lower() in ("true","1","yes")
    zd_only  = args.get("zero_day","").lower() in ("true","1","yes")
    cnx_only = args.get("cnx_match","").lower() in ("true","1","yes")
    try:    days = int(args.get("days") or 0)   # "" / None / junk → no date filter
    except (TypeError, ValueError): days = 0
    q        = args.get("q","").strip().lower()  # free-text search

    if severity:  items = [a for a in items if (a.get("severity","") or "").lower() == severity.lower()]
    if vendor:    items = [a for a in items if vendor in (a.get("vendor","") or a.get("source","")).lower()]
    if cve_id:    items = [a for a in items if cve_id in (a.get("cve","") or a.get("id","")).upper()]
    if kev_only:  items = [a for a in items if a.get("isKev") or a.get("source","") in ("cisa_kev","vulncheck_kev","CISA KEV")]
    if zd_only:   items = [a for a in items if a.get("zeroDay")]
    if cnx_only:  items = [a for a in items if a.get("cnxStack")]
    if days:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        items  = [a for a in items if (a.get("published") or "") >= cutoff[:10]]
    if q:
        items = [a for a in items if q in (
            (a.get("title","") or "") + " " +
            (a.get("cve","") or "") + " " +
            (a.get("vendor","") or "") + " " +
            (a.get("summary","") or "")
        ).lower()]
    return items


def _build_advisory_response(items: list, source: str, filters: dict, limit: int) -> dict:
    """Standard v1 advisory response envelope."""
    total_before_limit = len(items)
    items = items[:limit]
    return {
        "api_version":  "v1",
        "source":       source,
        "generated":    datetime.now(timezone.utc).isoformat(),
        "filters":      {k: v for k, v in filters.items() if v},
        "total":        total_before_limit,
        "returned":     len(items),
        "limit":        limit,
        "advisories":   items,
    }


# ── /v1/advisories ────────────────────────────────────────────────────────────
@app.route("/v1/advisories", methods=["GET"])
@require_api_key
def v1_advisories():
    """
    Fetch security advisories with optional filters.

    Query params:
      severity   = Critical | High | Medium | Low
      vendor     = cisco | fortinet | microsoft | ... (partial match)
      cve_id     = CVE-2026-12345
      kev        = true   → KEV-only
      zero_day   = true   → Zero-day only
      cnx_match  = true   → CNX Stack matches only
      days       = 30     → published in last N days
      q          = text   → free-text search across title/summary/CVE
      limit      = 50     → max results (cap 500)
      format     = json | summary  (summary = condensed, no full details)

    Auth: X-API-Key header
    """
    try:
        limit  = _clamp_int(request.args.get("limit"), 50, 1, 500)
        fmt    = request.args.get("format","json")
        items  = supa_load_advisory_cache()
        items  = _apply_advisory_filters(items, request.args)
        filters = {
            "severity":  request.args.get("severity",""),
            "vendor":    request.args.get("vendor",""),
            "cve_id":    request.args.get("cve_id",""),
            "kev":       request.args.get("kev",""),
            "zero_day":  request.args.get("zero_day",""),
            "cnx_match": request.args.get("cnx_match",""),
            "days":      request.args.get("days",""),
            "q":         request.args.get("q",""),
        }
        if fmt == "summary":
            items = [{
                "id":       a.get("id",""), "cve": a.get("cve",""),
                "title":    (a.get("title","") or "")[:120],
                "severity": a.get("severity",""), "cvss": a.get("cvss",""),
                "epss":     a.get("epss",""), "vendor": a.get("vendor",""),
                "published":a.get("published",""), "isKEV": a.get("isKEV",False),
                "zeroDay":  a.get("zeroDay",False), "cnxMatch": a.get("cnxStack",""), "cnxTier": a.get("cnxTier",""),
                "link":     a.get("link","") or a.get("url",""),
            } for a in items]
        return jsonify(_build_advisory_response(items, "cache", filters, limit))
    except Exception as e:
        log.error(f"[v1/advisories] {e}")
        return jsonify({"error": str(e)}), 500


# ── /v1/advisories/<cve_id> ───────────────────────────────────────────────────
@app.route("/v1/advisories/<cve_id>", methods=["GET"])
@require_api_key
def v1_advisory_detail(cve_id):
    """
    Get full details for a single CVE/advisory ID.
    Returns 404 if not found in active cache.
    """
    try:
        cve_id = cve_id.upper().strip()
        items  = supa_load_advisory_cache()
        match  = next((a for a in items if
                       (a.get("cve","") or "").upper() == cve_id or
                       (a.get("id","") or "").upper() == cve_id), None)
        if not match:
            return jsonify({
                "api_version": "v1",
                "found": False,
                "cve_id": cve_id,
                "message": "Advisory not found in active cache. Try /v1/archive for older advisories."
            }), 404
        return jsonify({"api_version":"v1","found":True,"advisory":match,
                        "generated":datetime.now(timezone.utc).isoformat()})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /v1/kev ───────────────────────────────────────────────────────────────────
@app.route("/v1/kev", methods=["GET"])
@require_api_key
def v1_kev():
    """
    Return CISA Known Exploited Vulnerabilities only.
    Params: limit (default 100, max 500), days (filter by published date)
    """
    try:
        limit = _clamp_int(request.args.get("limit"), 100, 1, 500)
        items = supa_load_advisory_cache()
        kev   = [a for a in items if a.get("isKev") or a.get("source","") in ("cisa_kev","vulncheck_kev","CISA KEV")]
        if request.args.get("days"):
            kev = _apply_advisory_filters(kev, request.args)
        return jsonify({
            "api_version": "v1",
            "generated":   datetime.now(timezone.utc).isoformat(),
            "total":       len(kev),
            "returned":    min(len(kev), limit),
            "advisories":  kev[:limit],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /v1/stats ─────────────────────────────────────────────────────────────────
@app.route("/v1/stats", methods=["GET"])
@require_api_key
def v1_stats():
    """
    Aggregate statistics — useful for dashboards and AI context summaries.
    Returns counts by severity, vendor, KEV, zero-day, CNX match.
    """
    try:
        items = supa_load_advisory_cache()
        vendor_counts = Counter(
            (a.get("vendor","") or a.get("source","unknown")).lower()
            for a in items
        )
        # Exclude news/intel items from vendor stats (they skew counts)
        advisories_only = [a for a in items if not a.get("isNews")]
        vc_filtered = Counter(
            (a.get("vendor","") or a.get("source","unknown")).lower()
            for a in advisories_only
            if (a.get("vendor","") or a.get("source","")) not in
               ("hackernews","securityweek","helpnetsec","therecord","bleepingcomputer",
                "darknetdiaries","krebsonsecurity","wired","ars_technica","cyberscoop")
        )
        return jsonify({
            "api_version":    "v1",
            "generated":      datetime.now(timezone.utc).isoformat(),
            "total":          len(items),
            "advisories_only":len(advisories_only),
            "by_severity": {
                "critical": sum(1 for a in items if a.get("severity") == "Critical"),
                "high":     sum(1 for a in items if a.get("severity") == "High"),
                "medium":   sum(1 for a in items if a.get("severity") == "Medium"),
                "low":      sum(1 for a in items if a.get("severity") == "Low"),
            },
            "kev_count":       sum(1 for a in items if a.get("isKev") or a.get("source","") in ("cisa_kev","vulncheck_kev","CISA KEV")),
            "zero_day_count":  sum(1 for a in items if a.get("zeroDay")),
            "cnx_match_count": sum(1 for a in items if a.get("cnxStack")),
            "patch_available": sum(1 for a in items if a.get("patch_status") == "available"),
            "top_vendors":     dict(vc_filtered.most_common(10)),
            "feed_count":      SOURCE_COUNT,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /v1/feeds ─────────────────────────────────────────────────────────────────
@app.route("/v1/feeds", methods=["GET"])
@require_api_key
def v1_feeds():
    """Feed health and source inventory."""
    try:
        disabled = {k for k, v in _feed_disabled.items() if v > time.time()}
        failing  = {k: v for k, v in _feed_failures.items() if v > 0}
        return jsonify({
            "api_version":   "v1",
            "generated":     datetime.now(timezone.utc).isoformat(),
            "total_sources": SOURCE_COUNT,
            "active":        SOURCE_COUNT - len(disabled),
            "disabled":      list(disabled),
            "failing":       failing,
            "sources":       list(TRUSTED_FEEDS.keys()),
            **_feed_health_report(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /v1/search ────────────────────────────────────────────────────────────────
@app.route("/v1/search", methods=["GET"])
@require_api_key
def v1_search():
    """
    Unified search across active + archived advisories.
    Params: q (required), severity, limit, include_archive (default false)
    """
    try:
        q = request.args.get("q","").strip()
        if not q:
            return jsonify({"error": "q parameter required"}), 400
        limit = _clamp_int(request.args.get("limit"), 50, 1, 200)
        items = supa_load_advisory_cache()
        items = _apply_advisory_filters(items, request.args)
        # Optionally include archive
        if request.args.get("include_archive","").lower() in ("true","1"):
            archived = supa_load_archived(limit=200, days_back=365)
            archived = _apply_advisory_filters(archived, request.args)
            # Merge, dedupe by id
            seen = {a.get("id") for a in items}
            items += [a for a in archived if a.get("id") not in seen]
        return jsonify({
            "api_version": "v1",
            "query":       q,
            "total":       len(items),
            "returned":    min(len(items), limit),
            "advisories":  items[:limit],
            "generated":   datetime.now(timezone.utc).isoformat(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════════════
# MCP TOOL INTERFACE — AI-native integration
# Follows MCP (Model Context Protocol) spec for tool discovery + execution
# Your AI interface calls /mcp/tools to discover capabilities, then
# /mcp/execute to run them with natural-language-parsed parameters
# ══════════════════════════════════════════════════════════════════════════════

MCP_TOOL_DEFS = [
    {
        "name":        "get_advisories",
        "description": "Fetch security advisories from the Concentrix GSE/SOC platform. Filter by severity, vendor, CVE ID, KEV status, zero-day, or free text. Use this to answer questions like 'what critical vulnerabilities exist this week' or 'show me Cisco advisories'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "severity":  {"type":"string","enum":["Critical","High","Medium","Low"],"description":"Filter by severity level"},
                "vendor":    {"type":"string","description":"Filter by vendor name e.g. cisco, fortinet, microsoft"},
                "cve_id":    {"type":"string","description":"Specific CVE ID e.g. CVE-2026-12345"},
                "kev":       {"type":"boolean","description":"If true, return only CISA Known Exploited Vulnerabilities"},
                "zero_day":  {"type":"boolean","description":"If true, return only zero-day vulnerabilities"},
                "cnx_match": {"type":"boolean","description":"If true, return only advisories matching Concentrix asset inventory"},
                "days":      {"type":"integer","description":"Return advisories published in last N days"},
                "q":         {"type":"string","description":"Free-text search across title, CVE ID, vendor, summary"},
                "limit":     {"type":"integer","description":"Max results to return (default 20, max 100)","default":20},
                "format":    {"type":"string","enum":["json","summary"],"description":"summary returns condensed fields for AI context efficiency"},
            }
        }
    },
    {
        "name":        "get_advisory_detail",
        "description": "Get full details for a specific CVE or advisory ID including CVSS score, EPSS probability, patch status, KEV due date, and affected assets.",
        "inputSchema": {
            "type": "object",
            "required": ["cve_id"],
            "properties": {
                "cve_id": {"type":"string","description":"CVE ID e.g. CVE-2026-12345"}
            }
        }
    },
    {
        "name":        "get_kev_list",
        "description": "Return the current CISA Known Exploited Vulnerabilities (KEV) that affect your environment. These require immediate attention and have CISA-mandated remediation deadlines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days":  {"type":"integer","description":"Filter to KEV entries added in last N days"},
                "limit": {"type":"integer","description":"Max results (default 50)","default":50}
            }
        }
    },
    {
        "name":        "get_stats",
        "description": "Get aggregate statistics about the current advisory landscape: counts by severity, vendor breakdown, KEV count, zero-day count, CNX Stack match count. Use for executive summaries or briefings.",
        "inputSchema": {"type":"object","properties":{}}
    },
    {
        "name":        "get_cnx_matches",
        "description": "Get all advisories that match Concentrix-deployed assets across Network, Server, Endpoint, and Application tiers. These are the highest-priority advisories for the SOC team.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tier":     {"type":"string","enum":["network","server","endpoint","app"],"description":"Filter by asset tier"},
                "severity": {"type":"string","enum":["Critical","High","Medium","Low"]},
                "limit":    {"type":"integer","default":50}
            }
        }
    },
    {
        "name":        "search_advisories",
        "description": "Full-text search across active and optionally archived advisories. Use when looking for a specific vulnerability by name, technology, or keyword.",
        "inputSchema": {
            "type": "object",
            "required": ["q"],
            "properties": {
                "q":               {"type":"string","description":"Search query"},
                "include_archive": {"type":"boolean","description":"Also search historical archive (default false)"},
                "severity":        {"type":"string","enum":["Critical","High","Medium","Low"]},
                "limit":           {"type":"integer","default":20}
            }
        }
    },
    {
        "name":        "get_feed_health",
        "description": "Check the health of all security advisory data sources. Returns active/disabled/failing feeds.",
        "inputSchema": {"type":"object","properties":{}}
    },
]


@app.route("/mcp/tools", methods=["GET"])
@require_api_key
def mcp_tools():
    """MCP tool discovery endpoint — returns all available tools with schemas."""
    return jsonify({
        "tools":      MCP_TOOL_DEFS,
        "server":     "Concentrix GSE/SOC Security Advisory Platform",
        "version":    "v1",
        "generated":  datetime.now(timezone.utc).isoformat(),
    })


@app.route("/mcp/execute", methods=["POST"])
@require_api_key
def mcp_execute():
    """
    MCP tool execution endpoint.
    Body: {"tool": "get_advisories", "input": {"severity": "Critical", "limit": 10}}
    Returns tool result in standard MCP content block format.
    """
    try:
        body  = request.json or {}
        tool  = body.get("tool","").strip()
        inp   = body.get("input", {})

        if not tool:
            return jsonify({"error": "tool name required"}), 400

        valid_tools = {t["name"] for t in MCP_TOOL_DEFS}
        if tool not in valid_tools:
            return jsonify({"error": f"Unknown tool: {tool}", "available": list(valid_tools)}), 400

        log.info(f"[MCP] Tool: {tool} | Input: {inp}")

        # ── Route to handler ──────────────────────────────────────────────
        if tool == "get_advisories":
            limit = _clamp_int(inp.get("limit"), 20, 1, 100)
            items = supa_load_advisory_cache()
            # Convert bool inputs (MCP sends actual booleans)
            class _Args:
                def get(self, k, d=""):
                    v = inp.get(k, d)
                    if isinstance(v, bool): return "true" if v else ""
                    return str(v) if v else d
            items = _apply_advisory_filters(items, _Args())
            fmt = inp.get("format","json")
            if fmt == "summary":
                items = [{"id":a.get("id"),"cve":a.get("cve"),"title":(a.get("title","") or "")[:120],
                          "severity":a.get("severity"),"cvss":a.get("cvss"),"epss":a.get("epss"),
                          "vendor":a.get("vendor"),"published":a.get("published"),
                          "isKEV":a.get("isKEV",False),"zeroDay":a.get("zeroDay",False),
                          "cnxMatch":a.get("cnxStack",""),"cnxTier":a.get("cnxTier",""),"link":a.get("link","")} for a in items]
            result = {"total": len(items), "returned": min(len(items),limit), "advisories": items[:limit]}

        elif tool == "get_advisory_detail":
            cve_id = (inp.get("cve_id","") or "").upper()
            items  = supa_load_advisory_cache()
            match  = next((a for a in items if
                           (a.get("cve","") or "").upper() == cve_id or
                           (a.get("id","") or "").upper() == cve_id), None)
            result = {"found": bool(match), "advisory": match} if match else {"found": False, "cve_id": cve_id}

        elif tool == "get_kev_list":
            limit = _clamp_int(inp.get("limit"), 50, 1, 500)
            items = supa_load_advisory_cache()
            kev   = [a for a in items if a.get("isKev") or a.get("source","") in ("cisa_kev","vulncheck_kev","CISA KEV")]
            result = {"total": len(kev), "returned": min(len(kev),limit), "advisories": kev[:limit]}

        elif tool == "get_stats":
            items  = supa_load_advisory_cache()
            vc     = Counter((a.get("vendor","") or a.get("source","unknown")).lower() for a in items)
            adv_only = [a for a in items if not a.get("isNews")]
            vc_f = Counter((a.get("vendor","") or a.get("source","unknown")).lower() for a in adv_only)
            result = {
                "total": len(items),
                "advisories_only": len(adv_only),
                "by_severity": {
                    "critical": sum(1 for a in items if a.get("severity")=="Critical"),
                    "high":     sum(1 for a in items if a.get("severity")=="High"),
                    "medium":   sum(1 for a in items if a.get("severity")=="Medium"),
                    "low":      sum(1 for a in items if a.get("severity")=="Low"),
                },
                "kev_count":       sum(1 for a in items if a.get("isKev") or a.get("source","") in ("cisa_kev","vulncheck_kev","CISA KEV")),
                "zero_day_count":  sum(1 for a in items if a.get("zeroDay")),
                "cnx_match_count": sum(1 for a in items if a.get("cnxStack")),
                "patch_available": sum(1 for a in items if a.get("patch_status")=="available"),
                "top_vendors":     dict(vc_f.most_common(10)),
            }

        elif tool == "get_cnx_matches":
            limit    = _clamp_int(inp.get("limit"), 50, 1, 500)
            tier_f   = (inp.get("tier","") or "").lower()
            sev_f    = inp.get("severity","")
            items    = supa_load_advisory_cache()
            matched  = [a for a in items if a.get("cnxStack")]
            if tier_f: matched = [a for a in matched if tier_f in (a.get("cnxTier","") or "").lower()]
            if sev_f:  matched = [a for a in matched if a.get("severity","").lower() == sev_f.lower()]
            result   = {"total": len(matched), "returned": min(len(matched),limit), "advisories": matched[:limit]}

        elif tool == "search_advisories":
            q       = inp.get("q","").strip()
            limit   = _clamp_int(inp.get("limit"), 20, 1, 200)
            inc_arc = inp.get("include_archive", False)
            class _Args2:
                def get(self, k, d=""):
                    if k == "q": return q
                    if k == "severity": return inp.get("severity","")
                    if k == "days": return ""
                    return d
            items  = supa_load_advisory_cache()
            items  = _apply_advisory_filters(items, _Args2())
            if inc_arc:
                archived = supa_load_archived(limit=200, days_back=365)
                archived = _apply_advisory_filters(archived, _Args2())
                seen = {a.get("id") for a in items}
                items += [a for a in archived if a.get("id") not in seen]
            result = {"query": q, "total": len(items), "returned": min(len(items),limit), "advisories": items[:limit]}

        elif tool == "get_feed_health":
            disabled = {k for k, v in _feed_disabled.items() if v > time.time()}
            result   = {
                "total_sources": SOURCE_COUNT,
                "active":        SOURCE_COUNT - len(disabled),
                "disabled":      list(disabled),
                "failing":       {k: v for k, v in _feed_failures.items() if v > 0},
                **_feed_health_report(),
            }
        else:
            return jsonify({"error": f"Handler not implemented for: {tool}"}), 501

        # Standard MCP content block response
        return jsonify({
            "tool":      tool,
            "content":   [{"type": "text", "text": json.dumps(result)}],
            "result":    result,
            "generated": datetime.now(timezone.utc).isoformat(),
        })

    except Exception as e:
        log.error(f"[MCP] Execute error: {e}")
        return jsonify({"error": str(e)}), 500


# ── /v1/ root — API discovery ─────────────────────────────────────────────────
@app.route("/v1/", methods=["GET"])
@app.route("/v1", methods=["GET"])
def v1_root():
    """API root — no auth required. Returns endpoint catalog for discovery."""
    return jsonify({
        "api":      "Concentrix GSE/SOC Security Advisory Platform",
        "version":  "v1",
        "base_url": "https://security-advisory-proxy-docker.onrender.com",
        "auth":     "X-API-Key header required for all endpoints except this one",
        "endpoints": {
            "GET  /v1/advisories":        "Filtered advisory feed (params: severity, vendor, cve_id, kev, zero_day, cnx_match, days, q, limit, format)",
            "GET  /v1/advisories/<id>":   "Single advisory by CVE ID",
            "GET  /v1/kev":               "CISA KEV list only",
            "GET  /v1/stats":             "Aggregate counts by severity/vendor/KEV",
            "GET  /v1/feeds":             "Feed health and source inventory",
            "GET  /v1/search":            "Full-text search (params: q, include_archive, severity, limit)",
            "GET  /mcp/tools":            "MCP tool definitions for AI integration",
            "POST /mcp/execute":          "MCP tool execution endpoint",
        },
        "generated": datetime.now(timezone.utc).isoformat(),
    })



# ══════════════════════════════════════════════════════════════════════════════
# API KEY ADMIN ROUTES — protected by internal dashboard auth (ACCESS_CODE)
# These are for the dashboard admin panel, NOT the public API
# ══════════════════════════════════════════════════════════════════════════════

def _generate_api_key(prefix: str = "cnx") -> str:
    """Generate a secure random API key: cnx_<32 hex chars>"""
    return f"{prefix}_{secrets.token_hex(16)}"


@app.route("/admin/keys", methods=["GET"])
@require_auth
@require_admin
def admin_list_keys():
    """List all API keys (dashboard admin only)."""
    try:
        r = requests.get(
            f"{SUPABASE_URL}/rest/v1/api_keys?select=key,name,owner,tier,rate_limit_per_hour,is_active,created_at,expires_at,last_used_at,total_requests,notes&order=created_at.desc",
            headers=supa_headers(), timeout=10)
        if r.status_code == 200:
            keys = r.json()
            # Mask key — show only first 8 + last 4 chars for security
            for k in keys:
                raw = k.get("key","")
                if len(raw) > 12:
                    k["key_masked"] = raw[:8] + "..." + raw[-4:]
                else:
                    k["key_masked"] = raw[:4] + "..."
                k["is_internal"] = (raw == ACCESS_CODE)
            return jsonify({"success": True, "keys": keys, "total": len(keys)})
        return jsonify({"success": False, "error": f"Supabase {r.status_code}"}), 500
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/admin/keys", methods=["POST"])
@require_auth
@require_admin
def admin_create_key():
    """
    Create a new API key.
    Body: {name, owner, tier, rate_limit_per_hour, expires_days, notes}
    """
    try:
        body = request.json or {}
        name  = (body.get("name","") or "").strip()
        if not name:
            return jsonify({"success": False, "error": "name is required"}), 400

        new_key     = _generate_api_key()
        tier        = body.get("tier","standard")
        rate_limit  = int(body.get("rate_limit_per_hour", 100))
        expires_days= int(body.get("expires_days", 0))
        expires_at  = None
        if expires_days > 0:
            expires_at = (datetime.now(timezone.utc) + timedelta(days=expires_days)).isoformat()

        row = {
            "key":                 new_key,
            "name":                name,
            "owner":               body.get("owner","").strip(),
            "tier":                tier,
            "rate_limit_per_hour": rate_limit,
            "is_active":           True,
            "expires_at":          expires_at,
            "notes":               body.get("notes","").strip(),
            "total_requests":      0,
        }
        r = requests.post(
            f"{SUPABASE_URL}/rest/v1/api_keys",
            headers={**supa_headers(), "Prefer": "return=representation"},
            json=row, timeout=10)
        if r.status_code in (200, 201):
            log.info(f"[API-KEY] Created key '{name}' tier={tier} limit={rate_limit}/h")
            return jsonify({
                "success":  True,
                "key":      new_key,   # full key shown ONCE at creation only
                "name":     name,
                "tier":     tier,
                "rate_limit_per_hour": rate_limit,
                "expires_at": expires_at,
                "message":  "Save this key securely — it will not be shown again."
            }), 201
        return jsonify({"success": False, "error": f"Supabase {r.status_code}: {r.text[:200]}"}), 500
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/admin/keys/<path:key_id>/revoke", methods=["POST"])
@require_auth
@require_admin
def admin_revoke_key(key_id):
    """Revoke (deactivate) an API key. Does not delete — keeps audit trail."""
    try:
        r = requests.patch(
            f"{SUPABASE_URL}/rest/v1/api_keys?key=eq.{_pgq(key_id)}",
            headers={**supa_headers(), "Prefer": "return=minimal"},
            json={"is_active": False}, timeout=10)
        # Evict from cache immediately
        _key_cache.pop(key_id, None)
        _key_cache_ts.pop(key_id, None)
        log.info(f"[API-KEY] Revoked key: {key_id[:8]}...")
        return jsonify({"success": True, "message": "Key revoked."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/admin/keys/<path:key_id>/activate", methods=["POST"])
@require_auth
@require_admin
def admin_activate_key(key_id):
    """Re-activate a previously revoked key."""
    try:
        r = requests.patch(
            f"{SUPABASE_URL}/rest/v1/api_keys?key=eq.{_pgq(key_id)}",
            headers={**supa_headers(), "Prefer": "return=minimal"},
            json={"is_active": True}, timeout=10)
        _key_cache.pop(key_id, None)  # force cache refresh on next use
        return jsonify({"success": True, "message": "Key activated."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/admin/keys/usage", methods=["GET"])
@require_auth
@require_admin
def admin_key_usage():
    """Return current in-memory rate limit usage for all active keys."""
    try:
        now = time.time()
        window_start = now - (now % 3600)
        usage = []
        with _rate_lock:
            for k, entry in _rate_counters.items():
                if entry.get("window_start", 0) >= window_start:
                    key_data = _key_cache.get(k) or {}
                    usage.append({
                        "key_masked": k[:8] + "..." + k[-4:] if len(k) > 12 else k[:4] + "...",
                        "name":       key_data.get("name","unknown"),
                        "tier":       key_data.get("tier",""),
                        "requests_this_hour": entry["count"],
                        "limit":      key_data.get("rate_limit_per_hour", 100),
                        "pct_used":   round(entry["count"] / max(key_data.get("rate_limit_per_hour",100),1) * 100, 1),
                    })
        usage.sort(key=lambda x: x["requests_this_hour"], reverse=True)
        return jsonify({
            "success":        True,
            "window_resets_in": f"{int(3600 - (now % 3600))}s",
            "active_keys_in_use": len(usage),
            "usage":          usage,
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

scheduler = BackgroundScheduler(timezone="UTC")
# ── Email schedule (IST) ────────────────────────────────────────────────────
# 08:00 IST → 1 combined email: Daily Digest + Morning Handover (merged)
# 08:05 IST → Teams notification
# 20:00 IST → Evening Handover (Teams + email)
def scheduled_severity_repair():
    """Nightly job: correct Critical rows in Supabase where NVD CVSS < 7.0."""
    if not (SUPABASE_URL and SUPABASE_KEY): return
    import time as _t
    log.info("[REPAIR-SEV-NIGHTLY] Starting nightly severity correction pass")
    try:
        r = requests.get(f"{SUPABASE_URL}/rest/v1/advisory_cache",
            headers=supa_headers(),
            params={"severity":"eq.Critical","select":"id,cve_id,cvss,data","limit":200},
            timeout=20)
        rows = r.json() if r.status_code==200 else []
    except Exception as e:
        log.error(f"[REPAIR-SEV-NIGHTLY] Supabase load failed: {e}"); return

    candidates = []
    for row in rows:
        try: cvss=float(row.get("cvss") or 0)
        except: cvss=0
        cve_id=(row.get("cve_id") or "").strip()
        data=row.get("data") or {}
        if cvss>0 and cvss<7.0 and cve_id.startswith("CVE-") and not data.get("_nvd_queried"):
            candidates.append({"id":row["id"],"cve_id":cve_id,"cvss":cvss,"data":data})

    if not candidates:
        log.info("[REPAIR-SEV-NIGHTLY] Nothing to repair ✅"); return

    log.info(f"[REPAIR-SEV-NIGHTLY] {len(candidates)} candidates to check")
    corrected=0
    SEV_MAP={(9.0,10.1):"Critical",(7.0,9.0):"High",(4.0,7.0):"Medium",(0.1,4.0):"Low"}
    for item in candidates[:50]:  # cap at 50/night to stay within NVD limits
        cve_id=item["cve_id"]
        try:
            resp=requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId":cve_id},timeout=12,
                headers={"User-Agent":"SecurityAdvisoryProxy/2.0"})
            if resp.status_code!=200: _t.sleep(0.7); continue
            vulns=resp.json().get("vulnerabilities",[])
            if not vulns: _t.sleep(0.7); continue
            cve_data=vulns[0].get("cve",{})
            nvd_cvss=None; nvd_sev=None
            for mk in ("cvssMetricV31","cvssMetricV30"):
                for m in cve_data.get("metrics",{}).get(mk,[]):
                    if m.get("type") in ("Primary","Secondary"):
                        nvd_cvss=m.get("cvssData",{}).get("baseScore")
                        nvd_sev=m.get("cvssData",{}).get("baseSeverity","").capitalize()
                        break
                if nvd_cvss: break
            if not nvd_cvss: _t.sleep(0.7); continue
            correct_sev=nvd_sev or next((s for (lo,hi),s in SEV_MAP.items() if lo<=nvd_cvss<hi),None)
            data=item["data"]; data["_nvd_queried"]=True
            if correct_sev and correct_sev!="Critical":
                data["severity"]=correct_sev; data["severity_corrected_by_nvd"]=True
                data["cvss"]=nvd_cvss
                requests.patch(f"{SUPABASE_URL}/rest/v1/advisory_cache?id=eq.{item['id']}",
                    headers={**supa_headers(),"Prefer":"return=minimal"},
                    json={"severity":correct_sev,"cvss":nvd_cvss,"data":data},timeout=10)
                log.info(f"[REPAIR-SEV-NIGHTLY] ✅ {cve_id}: Critical → {correct_sev} (CVSS {nvd_cvss})")
                corrected+=1
            else:
                requests.patch(f"{SUPABASE_URL}/rest/v1/advisory_cache?id=eq.{item['id']}",
                    headers={**supa_headers(),"Prefer":"return=minimal"},
                    json={"data":data},timeout=10)
        except Exception as e: log.debug(f"[REPAIR-SEV-NIGHTLY] {cve_id}: {e}")
        _t.sleep(0.7)
    log.info(f"[REPAIR-SEV-NIGHTLY] Done — {corrected}/{len(candidates)} corrected")


scheduler.add_job(scheduled_morning,      "cron", hour=2,  minute=30)   # 08:00 IST — combined digest+handover
scheduler.add_job(scheduled_teams,        "cron", hour=2,  minute=35)   # 08:05 IST — Teams morning card
scheduler.add_job(scheduled_patch_tuesday,"cron", hour=3,  minute=0)    # 08:30 IST — Patch Tuesday check
scheduler.add_job(supa_purge_old_acks,    "cron", hour=0,  minute=0)    # 00:00 UTC — purge old acks
scheduler.add_job(supa_save_archived,          "cron", hour=1,  minute=0)    # 01:00 UTC — nightly archive + purge
scheduler.add_job(scheduled_severity_repair,   "cron", hour=1,  minute=30)   # 01:30 UTC — nightly severity correction
scheduler.add_job(scheduled_handover,     "cron", hour=14, minute=30)   # 20:00 IST — evening handover
# cron-job.org is primary fetch trigger — internal disabled to prevent double alerts:
# scheduler.add_job(_background_fetch_and_cache, "interval", minutes=30, id="background_fetch")
scheduler.start()

if __name__ == "__main__":
    log.info(f"✅ Proxy listening on port {PORT}")
    app.run(host="0.0.0.0", port=PORT, debug=False)
