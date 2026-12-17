import json
import os
import logging
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
import asyncpg
import redis.asyncio as aioredis

BASE_DIR = Path(__file__).resolve().parent
# Shared modules: in the image they sit next to the app; in a checkout, one level up.
sys.path.insert(0, str(BASE_DIR.parent / "honeypots"))
sys.path.insert(0, str(BASE_DIR.parent))
import infra  # noqa: E402  the fake company (hosts, staff, planted credentials)
from api.story import attack_story  # noqa: E402
from pipeline.correlation import T as ATTACK_TECHNIQUES, TACTICS  # noqa: E402

logger = logging.getLogger("api")

# Keyword arguments rather than a DSN string, so passwords with URL
# characters (@ / # ? :) work. PG_DSN, if set, still takes precedence.
PG_DSN = os.environ.get("PG_DSN")
PG_PARAMS = {} if PG_DSN else {
    "user": os.environ.get("POSTGRES_USER", "cruxtrap"),
    "password": os.environ.get("POSTGRES_PASSWORD", "changeme"),
    "host": os.environ.get("POSTGRES_HOST", "postgres"),
    "port": int(os.environ.get("POSTGRES_PORT", "5432")),
    "database": os.environ.get("POSTGRES_DB", "cruxtrap"),
}

# Every honeypot the platform runs, in the order the dashboard lists them,
# with the port it listens on inside its container.
PROTOCOLS = ("ssh", "telnet", "ftp", "smtp", "rdp", "mysql")
PROTOCOL_INFO = {
    "ssh": {"port": 2222, "label": "OpenSSH shell"},
    "telnet": {"port": 2323, "label": "BusyBox shell"},
    "ftp": {"port": 2121, "label": "ProFTPD server"},
    "smtp": {"port": 2525, "label": "Postfix relay"},
    "rdp": {"port": 3389, "label": "Windows terminal server"},
    "mysql": {"port": 3306, "label": "MySQL 8.0"},
}
for _p, _info in PROTOCOL_INFO.items():  # the company host each honeypot plays
    _info["host"] = infra.host_for(_p).name
RL_ACTIONS = ("ALLOW", "DELAY", "FAKE", "TARPIT", "BLOCK")
THREAT_LEVELS = ("critical", "high", "medium", "low")
# How much each kind of command tells us (same table as the agent's reward).
INTEL_VALUE = {"download": 3, "persistence": 3, "lateral_movement": 3, "credential_access": 2,
               "privilege_escalation": 2, "remote_shell": 2, "code_execution": 2, "shell_execution": 2,
               "cleanup": 1.5, "discovery": 1, "encoding": 1, "permissions": 1, "destructive": 1,
               "disk_operations": 1, "process_control": 0.5}
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

def _num(value) -> str:
    try:
        return f"{int(value or 0):,}"
    except (TypeError, ValueError):
        return str(value)


def _duration(seconds) -> str:
    s = int(seconds or 0)
    if s < 60:
        return f"{s}s"
    m, s = divmod(s, 60)
    if m < 60:
        return f"{m}m {s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h {m:02d}m"


app = FastAPI(title="CRUXTRAP Dashboard")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
def flag(code) -> str:
    """ISO country code -> flag emoji (two regional-indicator letters)."""
    code = (code or "").upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


templates.env.filters["flag"] = flag
templates.env.globals.update(PROTOCOLS=PROTOCOLS, PROTOCOL_INFO=PROTOCOL_INFO, RL_ACTIONS=RL_ACTIONS,
                             TACTICS=TACTICS, ATTACK=ATTACK_TECHNIQUES, THREAT_LEVELS=THREAT_LEVELS,
                             COMPANY=infra.COMPANY, AD_DOMAIN=infra.AD_DOMAIN)
def _recent(value, seconds: int = 3600) -> bool:
    """True if a timestamp is within the last `seconds` (drives "live" pulses)."""
    return bool(value) and datetime.now(timezone.utc) - value < timedelta(seconds=seconds)


templates.env.filters.update(num=_num, dur=_duration)
templates.env.tests["recent"] = _recent
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(str(BASE_DIR / "static" / "favicon.ico"))


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    return not_found(request, "Page not found", "That page doesn't exist.", exc.status_code)


def not_found(request: Request, title: str, message: str, status: int = 404):
    return templates.TemplateResponse(request, "error.html", {
        "code": status, "title": title, "message": message,
    }, status_code=status)


@app.middleware("http")
async def reject_nul_bytes(request: Request, call_next):
    """PostgreSQL can't store or compare NUL characters, so a URL carrying one
    (a common scanner probe) is refused here instead of failing in a query."""
    if "\x00" in request.url.path or any("\x00" in v for v in request.query_params.values()):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "Bad request"}, status_code=400)
        return not_found(request, "Bad request", "The address contains characters that aren't allowed.", 400)
    return await call_next(request)


_pool = None


async def _init_connection(conn):
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def get_pool():
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(PG_DSN, **PG_PARAMS, min_size=2, max_size=5, init=_init_connection)
    return _pool


@app.on_event("shutdown")
async def shutdown():
    global _pool
    if _pool:
        await _pool.close()


async def fetch_rows(query: str, *args):
    pool = await get_pool()
    async with pool.acquire() as conn:
        return await conn.fetch(query, *args)


async def fetch_row(query: str, *args):
    pool = await get_pool()
    async with pool.acquire() as conn:
        return await conn.fetchrow(query, *args)


def _protocol_filter(protocol: Optional[str]) -> Optional[str]:
    return protocol if protocol in PROTOCOLS else None


async def totals():
    row = await fetch_row("""
        SELECT (SELECT COUNT(*) FROM attackers) AS attackers,
               (SELECT COUNT(*) FROM attackers WHERE last_seen > NOW() - INTERVAL '24 hours') AS attackers_24h,
               COUNT(*) AS sessions,
               COUNT(*) FILTER (WHERE start_time > NOW() - INTERVAL '24 hours') AS sessions_24h,
               COALESCE(SUM(commands_count), 0) AS commands,
               COALESCE(SUM(commands_count) FILTER (WHERE start_time > NOW() - INTERVAL '24 hours'), 0) AS commands_24h,
               COALESCE(SUM(malicious_count), 0) AS malicious,
               COUNT(*) FILTER (WHERE malicious_count > 0) AS hostile_sessions
        FROM sessions
    """)
    return dict(row) if row else {}


async def protocol_breakdown():
    """Per-honeypot activity, including honeypots that have not been hit yet."""
    rows = await fetch_rows("""
        SELECT protocol,
               COUNT(*) AS sessions,
               COUNT(DISTINCT src_ip) AS attackers,
               COALESCE(SUM(commands_count), 0) AS commands,
               COALESCE(SUM(login_attempts), 0) AS logins,
               COALESCE(SUM(malicious_count), 0) AS malicious,
               MAX(start_time) AS last_seen
        FROM sessions GROUP BY protocol
    """)
    found = {r["protocol"]: dict(r) for r in rows}
    empty = {"sessions": 0, "attackers": 0, "commands": 0, "logins": 0, "malicious": 0, "last_seen": None}
    ordered = [found.pop(p, {"protocol": p, **empty}) for p in PROTOCOLS]
    return ordered + list(found.values())


async def protocol_counts(table_sql: str) -> dict:
    rows = await fetch_rows(table_sql)
    return {r["protocol"]: r["c"] for r in rows}


# Activity chart ranges: bucket size and bucket count. Keys are the only values
# accepted from the request; anything else falls back to 24h.
ACTIVITY_RANGES = {"1h": (timedelta(minutes=5), 12), "24h": (timedelta(hours=1), 24), "7d": (timedelta(days=1), 7)}


async def activity_buckets(range_key: str) -> list[dict]:
    step, count = ACTIVITY_RANGES.get(range_key, ACTIVITY_RANGES["24h"])
    return [dict(r) for r in await fetch_rows("""
        WITH b AS (SELECT $1::interval AS step, date_bin($1::interval, NOW(), TIMESTAMPTZ '2000-01-01') AS last)
        SELECT h AS t,
               COUNT(s.id) AS sessions,
               COUNT(s.id) FILTER (WHERE s.malicious_count > 0) AS hostile
        FROM b CROSS JOIN generate_series(b.last - b.step * ($2::int - 1), b.last, b.step) AS h
        LEFT JOIN sessions s ON s.start_time >= h AND s.start_time < h + b.step
        GROUP BY h ORDER BY h
    """, step, count)]


@app.get("/", response_class=HTMLResponse)
async def stats_page(request: Request):
    activity = await activity_buckets("24h")
    hostile_feed = await fetch_rows("""
        SELECT a.session_id, a.action_type, a.command, a.rl_pattern, a.rl_action, a.created_at,
               s.src_ip, s.protocol
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.is_malicious
        ORDER BY a.created_at DESC LIMIT 8
    """)
    recent_sessions = await fetch_rows(
        "SELECT id, src_ip, username, protocol, commands_count, malicious_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 10"
    )
    top_attackers = await fetch_rows(
        "SELECT src_ip, protocols, total_connections, total_commands, last_seen, threat_level, campaign_id "
        "FROM attackers ORDER BY array_position(ARRAY['critical','high','medium','low'], threat_level), "
        "total_connections DESC LIMIT 8"
    )
    alerts = await fetch_rows(
        "SELECT id, severity, kind, title, src_ip, session_id, protocol, created_at FROM alerts "
        "ORDER BY array_position(ARRAY['critical','high','medium','low'], severity), created_at DESC LIMIT 4")
    threat_counts = {r["threat_level"]: r["c"] for r in await fetch_rows(
        "SELECT threat_level, COUNT(*) AS c FROM attackers GROUP BY 1")}
    return templates.TemplateResponse(request, "stats.html", {
        "alerts": alerts, "threat_counts": threat_counts,
        "t": await totals(),
        "protocols": await protocol_breakdown(),
        "activity": activity,
        "activity_max": max([r["sessions"] for r in activity] + [1]),
        "hostile_feed": hostile_feed,
        "recent_sessions": recent_sessions,
        "top_attackers": top_attackers,
        "map_hosts": infra.internal_hosts_table(),
    })


@app.get("/sessions", response_class=HTMLResponse)
async def sessions_page(request: Request, protocol: Optional[str] = None):
    proto = _protocol_filter(protocol)
    sessions = await fetch_rows(
        "SELECT id, src_ip, username, protocol, commands_count, malicious_count, login_attempts, "
        "login_success, start_time, end_time, duration_seconds FROM sessions "
        "WHERE ($1::text IS NULL OR protocol = $1) "
        "ORDER BY start_time DESC NULLS LAST LIMIT 200", proto
    )
    counts = await protocol_counts("SELECT protocol, COUNT(*) AS c FROM sessions GROUP BY protocol")
    return templates.TemplateResponse(request, "sessions.html", {
        "sessions": sessions, "protocol": proto, "counts": counts,
    })


_SHORT_ID = re.compile(r"[0-9a-f-]{6,36}")


@app.get("/sessions/{session_id}", response_class=HTMLResponse)
async def session_detail_page(request: Request, session_id: str):
    session = await fetch_row("SELECT * FROM sessions WHERE id = $1", session_id)
    if not session and _SHORT_ID.fullmatch(session_id):
        # The UI shows 8-character ids; accept any unique prefix.
        matches = await fetch_rows("SELECT id FROM sessions WHERE id LIKE $1 || '%' LIMIT 2", session_id)
        if len(matches) == 1:
            return RedirectResponse(f"/sessions/{matches[0]['id']}", status_code=307)
    if not session:
        return not_found(request, "Session not found", f"No session with id {session_id}.")
    actions = await fetch_rows(
        "SELECT * FROM session_actions WHERE session_id = $1 ORDER BY action_seq, id", session_id
    )
    return templates.TemplateResponse(request, "session_detail.html", {
        "session": session, "actions": actions,
    })


@app.get("/attackers", response_class=HTMLResponse)
async def attackers_page(request: Request):
    attackers = await fetch_rows("""
        SELECT a.id, a.src_ip, a.username, a.protocols, a.total_connections,
               a.total_commands, a.first_seen, a.last_seen, a.threat_level, a.labels, a.campaign_id,
               COALESCE((SELECT SUM(malicious_count) FROM sessions s WHERE s.src_ip = a.src_ip), 0) AS malicious
        FROM attackers a ORDER BY a.last_seen DESC NULLS LAST LIMIT 200
    """)
    return templates.TemplateResponse(request, "attackers.html", {"attackers": attackers})


@app.get("/attackers/{ip}", response_class=HTMLResponse)
async def attacker_profile_page(request: Request, ip: str):
    attacker = await fetch_row("SELECT * FROM attackers WHERE src_ip = $1", ip)
    if not attacker:
        return not_found(request, "Attacker not found", f"No activity recorded from {ip}.")
    sessions = await fetch_rows(
        "SELECT id, username, protocol, commands_count, malicious_count, login_success, start_time, duration_seconds "
        "FROM sessions WHERE src_ip = $1 ORDER BY start_time DESC NULLS LAST LIMIT 50", ip
    )
    credentials = await fetch_rows("""
        SELECT s.protocol, a.username, a.password, COUNT(*) AS attempts,
               BOOL_OR(a.action_type = 'login_success') AS accepted
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE s.src_ip = $1 AND a.action_type IN ('login_success', 'login_failure')
        GROUP BY s.protocol, a.username, a.password ORDER BY attempts DESC LIMIT 50
    """, ip)
    summary = await fetch_row("""
        SELECT COALESCE((SELECT SUM(malicious_count) FROM sessions WHERE src_ip = $1), 0) AS malicious,
               (SELECT COUNT(DISTINCT (a.username, a.password))
                FROM session_actions a JOIN sessions s ON s.id = a.session_id
                WHERE s.src_ip = $1 AND a.action_type IN ('login_success', 'login_failure')) AS credential_pairs,
               (SELECT COUNT(*) FROM sessions WHERE src_ip = $1) AS session_count,
               (SELECT COUNT(*) FROM session_actions a JOIN sessions s ON s.id = a.session_id
                WHERE s.src_ip = $1 AND a.action_type NOT IN ('connection', 'disconnection')) AS action_count
    """, ip)
    columns = """a.session_id, a.action_type, a.command, a.username, a.mitre_technique, a.mitre_tactic,
               a.host, a.is_malicious, a.timestamp, s.protocol, a.details->>'breadcrumb' AS breadcrumb,
               a.details->>'to_host' AS to_host, a.details->>'success' AS success"""
    # Newest 300 actions, shown oldest first: a long brute-force run can't push
    # the attack that followed it off the page.
    timeline = list(reversed(await fetch_rows(f"""
        SELECT {columns}
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE s.src_ip = $1 AND a.action_type NOT IN ('connection', 'disconnection')
        ORDER BY a.timestamp DESC, a.id DESC LIMIT 300
    """, ip)))
    # The story needs the first action of each tactic across *all* actions (13 rows at most).
    tactic_firsts = await fetch_rows(f"""
        SELECT DISTINCT ON (a.mitre_tactic) {columns}
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE s.src_ip = $1 AND a.mitre_tactic IS NOT NULL
        ORDER BY a.mitre_tactic, a.timestamp, a.id
    """, ip)
    alerts = await fetch_rows(
        "SELECT severity, kind, title, created_at, session_id FROM alerts WHERE src_ip = $1 "
        "ORDER BY created_at DESC LIMIT 20", ip)
    campaign = await fetch_row("SELECT * FROM campaigns WHERE id = $1", attacker["campaign_id"]) \
        if attacker["campaign_id"] else None
    peers = await fetch_rows(
        "SELECT src_ip, threat_level FROM attackers WHERE campaign_id = $1 AND src_ip <> $2 LIMIT 20",
        attacker["campaign_id"], ip) if attacker["campaign_id"] else []
    timeline = [dict(r) for r in timeline]
    groups: dict = {}
    for e in timeline:  # one collapsible block per session, in the order they started
        g = groups.setdefault(e["session_id"], {"session_id": e["session_id"], "protocol": e["protocol"],
                                                "start": e["timestamp"], "hosts": [], "items": [], "hostile": 0})
        g["items"].append(e)
        g["hostile"] += 1 if e["is_malicious"] else 0
        if e.get("host") and e["host"] not in g["hosts"]:
            g["hosts"].append(e["host"])
    return templates.TemplateResponse(request, "attacker_profile.html", {
        "timeline": timeline, "groups": list(groups.values()),
        "story": attack_story(sorted((dict(r) for r in tactic_firsts), key=lambda e: e["timestamp"])),
        "action_count": summary["action_count"],
        "alerts": alerts, "campaign": campaign, "peers": peers,
        "attacker": attacker, "sessions": sessions, "credentials": credentials,
        "malicious": summary["malicious"],
        "credential_pairs": summary["credential_pairs"], "session_count": summary["session_count"],
    })


_TOP_CREDENTIAL_SQL = """
    SELECT a.{col} AS value, COUNT(*) AS c
    FROM session_actions a JOIN sessions s ON s.id = a.session_id
    WHERE a.action_type IN ('login_success', 'login_failure') AND COALESCE(a.{col}, '') <> ''
      AND ($1::text IS NULL OR s.protocol = $1)
    GROUP BY 1 ORDER BY c DESC, 1 LIMIT 8
"""
# Built once from fixed column names, never from request data.
TOP_CREDENTIAL_QUERIES = {col: _TOP_CREDENTIAL_SQL.format(col=col) for col in ("username", "password")}


@app.get("/credentials", response_class=HTMLResponse)
async def credentials_page(request: Request, protocol: Optional[str] = None):
    proto = _protocol_filter(protocol)
    creds = await fetch_rows("""
        SELECT s.protocol, a.username, a.password, COUNT(*) AS attempts,
               COUNT(DISTINCT s.src_ip) AS sources,
               BOOL_OR(a.action_type = 'login_success') AS accepted,
               MAX(a.created_at) AS last_seen
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type IN ('login_success', 'login_failure')
          AND ($1::text IS NULL OR s.protocol = $1)
        GROUP BY s.protocol, a.username, a.password
        ORDER BY attempts DESC, last_seen DESC LIMIT 300
    """, proto)
    top = {field: await fetch_rows(query, proto) for field, query in TOP_CREDENTIAL_QUERIES.items()}
    counts = await protocol_counts("""
        SELECT s.protocol, COUNT(*) AS c FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type IN ('login_success', 'login_failure') GROUP BY s.protocol
    """)
    return templates.TemplateResponse(request, "credentials.html", {
        "credentials": creds, "protocol": proto, "counts": counts,
        "top_usernames": top["username"], "top_passwords": top["password"],
        "top_max": max([r["c"] for r in top["username"] + top["password"]] + [1]),
    })


@app.get("/captures", response_class=HTMLResponse)
async def captures_page(request: Request):
    """Things attackers handed us: emails (SMTP), SQL (MySQL), file transfers (FTP)."""
    mails = await fetch_rows("""
        SELECT a.session_id, s.src_ip, a.details, a.created_at
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type = 'mail_captured'
        ORDER BY a.created_at DESC LIMIT 50
    """)
    queries = await fetch_rows("""
        SELECT a.session_id, s.src_ip, a.username, a.command, a.rl_pattern, a.created_at
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type = 'query' AND a.is_malicious
        ORDER BY a.created_at DESC LIMIT 100
    """)
    files = await fetch_rows("""
        SELECT a.session_id, s.src_ip, s.protocol, a.action_type, a.details, a.created_at
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type IN ('file_upload', 'file_download')
        ORDER BY a.created_at DESC LIMIT 100
    """)
    return templates.TemplateResponse(request, "captures.html", {
        "mails": mails, "queries": queries, "files": files,
    })


_redis = None


async def shared_q_table() -> list[dict]:
    """The score table SSH and Telnet share (Redis), one row per situation."""
    global _redis
    try:
        if _redis is None:
            _redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                                    socket_timeout=2, socket_connect_timeout=2)
        q, n = await _redis.hgetall("rl:q"), await _redis.hgetall("rl:n")
    except Exception as e:
        logger.warning("Could not read the shared Q-table: %s", e)
        return []
    rows: dict[str, dict] = {}
    for key, value in q.items():
        state, action = key.rsplit("|", 1)
        row = rows.setdefault(state, {"state": state, "scores": {}, "tries": 0})
        row["scores"][action] = float(value)
        row["tries"] += int(n.get(key, 0))
    out = []
    for row in rows.values():
        pattern, phase, profile = (row["state"].split("|") + ["", "", ""])[:3]
        best = max(row["scores"], key=row["scores"].get)
        out.append({**row, "pattern": pattern, "phase": phase, "profile": profile, "best": best})
    return sorted(out, key=lambda r: (-r["tries"], r["state"]))[:60]


@app.get("/rl", response_class=HTMLResponse)
async def rl_stats_page(request: Request):
    rl_actions = await fetch_rows(
        "SELECT a.command, a.rl_action, a.rl_pattern, a.is_malicious, a.action_seq, a.session_id, "
        "a.created_at, s.protocol, s.src_ip "
        "FROM session_actions a JOIN sessions s ON s.id = a.session_id "
        "WHERE a.rl_action IS NOT NULL AND a.rl_action != '' "
        "ORDER BY a.created_at DESC NULLS LAST LIMIT 100"
    )
    rows = await fetch_rows(
        "SELECT s.protocol, a.rl_action, COUNT(*) as c FROM session_actions a "
        "JOIN sessions s ON s.id = a.session_id "
        "WHERE a.rl_action IS NOT NULL AND a.rl_action != '' "
        "GROUP BY s.protocol, a.rl_action"
    )
    distribution: dict[str, dict] = {}
    for r in rows:
        entry = distribution.setdefault(r["protocol"], {"total": 0, "actions": {}})
        entry["actions"][r["rl_action"]] = r["c"]
        entry["total"] += r["c"]
    patterns = await fetch_rows("""
        SELECT rl_pattern AS pattern, COUNT(*) AS c FROM session_actions
        WHERE rl_action <> '' AND rl_pattern NOT IN ('', 'none')
        GROUP BY 1 ORDER BY c DESC LIMIT 8
    """)
    intel_case = "CASE a.rl_pattern " + " ".join(
        f"WHEN '{k}' THEN {v}" for k, v in INTEL_VALUE.items()) + " ELSE 0 END"   # fixed table, no request data
    comparison = await fetch_rows(f"""
        SELECT s.policy, COUNT(*) AS sessions,
               ROUND(AVG(s.commands_count)::numeric, 2) AS avg_commands,
               ROUND(AVG(s.duration_seconds)::numeric, 1) AS avg_duration,
               ROUND(AVG(COALESCE(i.intel, 0))::numeric, 2) AS avg_intel,
               ROUND(100.0 * AVG(CASE WHEN s.commands_count >= 5 THEN 1 ELSE 0 END), 1) AS pct_long
        FROM sessions s
        LEFT JOIN LATERAL (SELECT SUM({intel_case}) AS intel FROM session_actions a
                           WHERE a.session_id = s.id AND a.action_type = 'command') i ON TRUE
        WHERE s.policy IS NOT NULL AND s.protocol IN ('ssh', 'telnet')
        GROUP BY s.policy ORDER BY s.policy
    """)
    q_table = await shared_q_table()
    return templates.TemplateResponse(request, "rl_stats.html", {
        "comparison": {r["policy"]: r for r in comparison}, "q_table": q_table,
        "rl_actions": rl_actions, "distribution": distribution,
        "patterns": patterns, "patterns_max": max([r["c"] for r in patterns] + [1]),
    })


@app.get("/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request, severity: Optional[str] = None):
    sev = severity if severity in THREAT_LEVELS else None
    alerts = await fetch_rows("""
        SELECT id, created_at, last_seen, severity, kind, title, src_ip, session_id, protocol, details, hits
        FROM alerts WHERE ($1::text IS NULL OR severity = $1)
        ORDER BY created_at DESC LIMIT 300
    """, sev)
    counts = {r["severity"]: r["c"] for r in await fetch_rows("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY 1")}
    return templates.TemplateResponse(request, "alerts.html", {"alerts": alerts, "severity": sev, "counts": counts})


@app.get("/campaigns", response_class=HTMLResponse)
async def campaigns_page(request: Request):
    campaigns = await fetch_rows("SELECT * FROM campaigns ORDER BY last_seen DESC NULLS LAST LIMIT 100")
    members = await fetch_rows("""
        SELECT campaign_id, src_ip, threat_level, protocols, total_connections
        FROM attackers WHERE campaign_id IS NOT NULL ORDER BY campaign_id, total_connections DESC
    """)
    by_campaign: dict[str, list] = {}
    for m in members:
        by_campaign.setdefault(m["campaign_id"], []).append(m)
    return templates.TemplateResponse(request, "campaigns.html", {"campaigns": campaigns, "members": by_campaign})


@app.get("/attack", response_class=HTMLResponse)
async def attack_page(request: Request):
    rows = await fetch_rows("""
        SELECT mitre_tactic AS tactic, mitre_technique AS technique, COUNT(*) AS hits,
               COUNT(DISTINCT s.src_ip) AS ips, MAX(a.timestamp) AS last_seen
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE mitre_technique IS NOT NULL GROUP BY 1, 2
    """)
    matrix = {t: [] for t in TACTICS}
    for r in rows:
        if r["tactic"] in matrix:
            name = ATTACK_TECHNIQUES.get(r["technique"], (r["technique"], ""))[0]
            matrix[r["tactic"]].append({**dict(r), "name": name})
    for t in matrix:
        matrix[t].sort(key=lambda x: -x["hits"])
    examples = await fetch_rows("""
        SELECT DISTINCT ON (mitre_technique) mitre_technique, command, s.src_ip, a.session_id
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE mitre_technique IS NOT NULL AND COALESCE(command, '') <> ''
        ORDER BY mitre_technique, a.timestamp DESC
    """)
    return templates.TemplateResponse(request, "attack.html", {
        "matrix": matrix, "max_hits": max([r["hits"] for r in rows] + [1]),
        "examples": {e["mitre_technique"]: e for e in examples},
        "observed": len(rows),
    })


@app.get("/geo", response_class=HTMLResponse)
async def geo_page(request: Request):
    """Attacker origins from GeoLite2: a world map, top countries and every located address."""
    located = await fetch_rows("""
        SELECT g.src_ip, g.country, g.country_code, g.city, g.latitude, g.longitude, g.scope,
               a.threat_level, a.total_connections, a.protocols, a.last_seen
        FROM attacker_geo g JOIN attackers a ON a.src_ip = g.src_ip
        ORDER BY a.last_seen DESC NULLS LAST LIMIT 500
    """)
    countries = await fetch_rows("""
        SELECT g.country, g.country_code, COUNT(*) AS attackers, COALESCE(SUM(a.total_connections), 0) AS connections
        FROM attacker_geo g JOIN attackers a ON a.src_ip = g.src_ip
        WHERE g.country IS NOT NULL
        GROUP BY g.country, g.country_code ORDER BY attackers DESC, connections DESC LIMIT 12
    """)
    scopes = {r["scope"]: r["c"] for r in await fetch_rows(
        "SELECT g.scope, COUNT(*) AS c FROM attacker_geo g GROUP BY g.scope")}
    points = [r for r in located if r["latitude"] is not None and r["longitude"] is not None]
    return templates.TemplateResponse(request, "geo.html", {
        "located": located, "points": points, "countries": countries,
        "countries_max": max([r["attackers"] for r in countries] + [1]),
        "cities": len({(r["country"], r["city"]) for r in located if r["city"]}),
        "scopes": scopes,
    })


@app.get("/infrastructure", response_class=HTMLResponse)
async def infrastructure_page(request: Request):
    activity = {r["protocol"]: r for r in await fetch_rows("""
        SELECT protocol, COUNT(*) AS sessions, COUNT(DISTINCT src_ip) AS ips, MAX(start_time) AS last_seen
        FROM sessions GROUP BY protocol
    """)}
    host_hits = {r["host"]: r for r in await fetch_rows("""
        SELECT details->>'to_host' AS host, COUNT(*) AS attempts,
               COUNT(*) FILTER (WHERE details->>'success' = 'true') AS successes
        FROM session_actions WHERE action_type = 'lateral_movement' GROUP BY 1
    """)}
    moves = await fetch_rows("""
        SELECT details->>'from_host' AS from_host, details->>'to_host' AS to_host, a.username,
               details->>'success' = 'true' AS success, details->>'reason' AS reason, s.src_ip, a.timestamp, a.session_id
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE action_type = 'lateral_movement' ORDER BY a.timestamp DESC LIMIT 30
    """)
    crumb_use = {r["breadcrumb"]: r for r in await fetch_rows("""
        SELECT details->>'breadcrumb' AS breadcrumb, COUNT(*) AS uses, COUNT(DISTINCT s.src_ip) AS ips,
               array_agg(DISTINCT s.protocol) AS used_on, MAX(a.timestamp) AS last_used
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE details ? 'breadcrumb' GROUP BY 1
    """)}
    hosts = []
    for h in infra.internal_hosts_table():
        act = activity.get(h["honeypot"]) if h["honeypot"] else None
        hosts.append({**h, "activity": act, "lateral": host_hits.get(h["name"])})
    return templates.TemplateResponse(request, "infrastructure.html", {
        "hosts": hosts, "moves": moves, "breadcrumbs": infra.BREADCRUMBS, "crumb_use": crumb_use,
        "staff": infra.STAFF, "public_domain": infra.PUBLIC_DOMAIN, "netbios": infra.NETBIOS_DOMAIN,
    })


@app.get("/api/feed")
async def api_feed(after: Optional[str] = None):
    """Hostile actions newer than `after` (ISO time), newest first — the overview's live feed."""
    try:
        since = datetime.fromisoformat(after) if after else datetime.now(timezone.utc) - timedelta(days=3650)
    except ValueError:
        since = datetime.now(timezone.utc)
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    rows = await fetch_rows("""
        SELECT a.id, a.session_id, a.action_type, a.command, a.rl_pattern, a.created_at,
               s.src_ip, s.protocol
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.is_malicious AND a.created_at > $1
        ORDER BY a.created_at DESC LIMIT 8
    """, since)
    return [
        {
            "id": r["id"], "session_id": r["session_id"], "action_type": r["action_type"],
            "command": r["command"], "pattern": r["rl_pattern"], "src_ip": r["src_ip"],
            "protocol": r["protocol"], "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]


@app.get("/api/activity")
async def api_activity(range: str = "24h"):  # noqa: A002  the query parameter's public name
    key = range if range in ACTIVITY_RANGES else "24h"
    buckets = await activity_buckets(key)
    return {
        "range": key,
        "buckets": [{"t": b["t"].isoformat(), "sessions": b["sessions"], "hostile": b["hostile"]} for b in buckets],
        "max": max([b["sessions"] for b in buckets] + [1]),
    }


@app.get("/api/map")
async def api_map(minutes: int = 15):
    """Live network map: which decoy hosts were hit recently, and lateral hops between them."""
    since = datetime.now(timezone.utc) - timedelta(minutes=min(max(minutes, 1), 1440))
    host_of = {h.honeypot: h.name for h in infra.HOSTS if h.honeypot}
    hits = {r["protocol"]: r for r in await fetch_rows("""
        SELECT protocol, COUNT(*) AS sessions, COUNT(*) FILTER (WHERE malicious_count > 0) AS hostile
        FROM sessions WHERE start_time > $1 GROUP BY protocol
    """, since)}
    lateral = await fetch_rows("""
        SELECT details->>'from_host' AS from_host, details->>'to_host' AS to_host, COUNT(*) AS c,
               BOOL_OR(details->>'success' = 'true') AS success
        FROM session_actions WHERE action_type = 'lateral_movement' AND timestamp > $1 GROUP BY 1, 2
    """, since)
    recent = await fetch_rows("""
        SELECT protocol, src_ip, malicious_count > 0 AS hostile, start_time
        FROM sessions WHERE start_time > $1 ORDER BY start_time DESC LIMIT 20
    """, since)
    hosts = []
    for h in infra.HOSTS:
        r = hits.get(h.honeypot) if h.honeypot else None
        hosts.append({"name": h.name, "ip": h.ip, "honeypot": h.honeypot,
                      "hits": r["sessions"] if r else 0, "hostile": r["hostile"] if r else 0})
    links = [{"from": "internet", "to": host_of[p], "count": r["sessions"], "success": True}
             for p, r in hits.items() if p in host_of]
    links += [{"from": r["from_host"], "to": r["to_host"], "count": r["c"], "success": bool(r["success"])}
              for r in lateral if r["from_host"] and r["to_host"]]
    return {
        "hosts": hosts,
        "links": links,
        "recent": [{"protocol": r["protocol"], "host": host_of.get(r["protocol"]), "src_ip": r["src_ip"],
                    "hostile": bool(r["hostile"]), "at": r["start_time"].isoformat() if r["start_time"] else None}
                   for r in recent],
    }


@app.get("/api/stats")
async def api_stats():
    t = await totals()
    recent = await fetch_rows(
        "SELECT id, src_ip, username, protocol, commands_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 5"
    )
    return {
        "total_attackers": t["attackers"],
        "total_sessions": t["sessions"],
        "total_commands": t["commands"],
        "total_malicious": t["malicious"],
        "attackers_24h": t["attackers_24h"],
        "sessions_24h": t["sessions_24h"],
        "commands_24h": t["commands_24h"],
        "hostile_sessions": t["hostile_sessions"],
        "by_protocol": [
            {**p, "last_seen": p["last_seen"].isoformat() if p["last_seen"] else None}
            for p in await protocol_breakdown()
        ],
        "recent": [
            {
                "id": r["id"],
                "src_ip": r["src_ip"],
                "username": r["username"],
                "protocol": r["protocol"],
                "commands_count": r["commands_count"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "duration_seconds": r["duration_seconds"],
            }
            for r in recent
        ],
    }
