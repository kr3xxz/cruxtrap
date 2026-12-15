import json
import os
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
import asyncpg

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
PROTOCOLS = ("ssh", "telnet", "ftp", "http", "smtp", "mysql")
PROTOCOL_INFO = {
    "ssh": {"port": 2222, "label": "OpenSSH shell"},
    "telnet": {"port": 2323, "label": "BusyBox shell"},
    "ftp": {"port": 2121, "label": "ProFTPD server"},
    "http": {"port": 8080, "label": "WordPress site"},
    "smtp": {"port": 2525, "label": "Postfix relay"},
    "mysql": {"port": 3306, "label": "MySQL 8.0"},
}
RL_ACTIONS = ("ALLOW", "DELAY", "FAKE", "INSULT", "BLOCK")

BASE_DIR = Path(__file__).resolve().parent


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
templates.env.globals.update(PROTOCOLS=PROTOCOLS, PROTOCOL_INFO=PROTOCOL_INFO, RL_ACTIONS=RL_ACTIONS)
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


@app.get("/", response_class=HTMLResponse)
async def stats_page(request: Request):
    activity = await fetch_rows("""
        SELECT h AS hour,
               COUNT(s.id) AS sessions,
               COUNT(s.id) FILTER (WHERE s.malicious_count > 0) AS hostile
        FROM generate_series(date_trunc('hour', NOW()) - INTERVAL '23 hours',
                             date_trunc('hour', NOW()), INTERVAL '1 hour') AS h
        LEFT JOIN sessions s ON s.start_time >= h AND s.start_time < h + INTERVAL '1 hour'
        GROUP BY h ORDER BY h
    """)
    hostile_feed = await fetch_rows("""
        SELECT a.session_id, a.action_type, a.command, a.rl_pattern, a.rl_action, a.created_at,
               s.src_ip, s.protocol, s.country
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.is_malicious
        ORDER BY a.created_at DESC LIMIT 8
    """)
    countries = await fetch_rows("""
        SELECT COALESCE(country, 'Unknown') AS country, COUNT(*) AS attackers
        FROM attackers GROUP BY 1 ORDER BY attackers DESC, country LIMIT 6
    """)
    recent_sessions = await fetch_rows(
        "SELECT id, src_ip, username, protocol, country, commands_count, malicious_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 10"
    )
    top_attackers = await fetch_rows(
        "SELECT src_ip, country, protocols, total_connections, total_commands, last_seen "
        "FROM attackers ORDER BY total_connections DESC LIMIT 8"
    )
    return templates.TemplateResponse(request, "stats.html", {
        "t": await totals(),
        "protocols": await protocol_breakdown(),
        "activity": activity,
        "activity_max": max([r["sessions"] for r in activity] + [1]),
        "hostile_feed": hostile_feed,
        "countries": countries,
        "countries_max": max([r["attackers"] for r in countries] + [1]),
        "recent_sessions": recent_sessions,
        "top_attackers": top_attackers,
    })


@app.get("/sessions", response_class=HTMLResponse)
async def sessions_page(request: Request, protocol: Optional[str] = None):
    proto = _protocol_filter(protocol)
    sessions = await fetch_rows(
        "SELECT id, src_ip, username, protocol, country, commands_count, malicious_count, login_attempts, "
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
        SELECT a.id, a.src_ip, a.username, a.country, a.city, a.protocols, a.total_connections,
               a.total_commands, a.first_seen, a.last_seen,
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
    hostile = await fetch_rows("""
        SELECT a.session_id, a.command, a.rl_pattern, a.action_type, a.created_at, s.protocol
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE s.src_ip = $1 AND a.is_malicious ORDER BY a.created_at DESC LIMIT 30
    """, ip)
    summary = await fetch_row("""
        SELECT COALESCE((SELECT SUM(malicious_count) FROM sessions WHERE src_ip = $1), 0) AS malicious,
               (SELECT COUNT(DISTINCT (a.username, a.password))
                FROM session_actions a JOIN sessions s ON s.id = a.session_id
                WHERE s.src_ip = $1 AND a.action_type IN ('login_success', 'login_failure')) AS credential_pairs,
               (SELECT COUNT(*) FROM sessions WHERE src_ip = $1) AS session_count
    """, ip)
    return templates.TemplateResponse(request, "attacker_profile.html", {
        "attacker": attacker, "sessions": sessions, "credentials": credentials,
        "hostile": hostile, "malicious": summary["malicious"],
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
        SELECT a.session_id, s.src_ip, s.country, a.details, a.created_at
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
    return templates.TemplateResponse(request, "rl_stats.html", {
        "rl_actions": rl_actions, "distribution": distribution,
        "patterns": patterns, "patterns_max": max([r["c"] for r in patterns] + [1]),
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


@app.get("/api/stats")
async def api_stats():
    t = await totals()
    recent = await fetch_rows(
        "SELECT id, src_ip, username, protocol, country, commands_count, start_time, duration_seconds "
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
                "country": r["country"],
                "commands_count": r["commands_count"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "duration_seconds": r["duration_seconds"],
            }
            for r in recent
        ],
    }
