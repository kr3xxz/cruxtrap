import json
import os
import logging
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import asyncpg

logger = logging.getLogger("api")

PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

# Every honeypot the platform runs, in the order the dashboard lists them.
PROTOCOLS = ("ssh", "telnet", "ftp", "http", "smtp", "mysql")

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="CRUXTRAP Dashboard")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.globals["PROTOCOLS"] = PROTOCOLS
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(str(BASE_DIR / "static" / "favicon.ico"))

_pool = None


async def _init_connection(conn):
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def get_pool():
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5, init=_init_connection)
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
               COUNT(*) AS sessions,
               COALESCE(SUM(commands_count), 0) AS commands,
               COALESCE(SUM(malicious_count), 0) AS malicious
        FROM sessions
    """)
    return dict(row) if row else {"attackers": 0, "sessions": 0, "commands": 0, "malicious": 0}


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


@app.get("/", response_class=HTMLResponse)
async def stats_page(request: Request):
    recent_sessions = await fetch_rows(
        "SELECT id, src_ip, username, protocol, country, commands_count, malicious_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 20"
    )
    top_attackers = await fetch_rows(
        "SELECT src_ip, country, protocols, total_connections, total_commands, last_seen "
        "FROM attackers ORDER BY total_connections DESC LIMIT 10"
    )
    t = await totals()
    return templates.TemplateResponse(request, "stats.html", {
        "total_attackers": t["attackers"],
        "total_sessions": t["sessions"],
        "total_commands": t["commands"],
        "total_malicious": t["malicious"],
        "protocols": await protocol_breakdown(),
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
        "ORDER BY start_time DESC NULLS LAST LIMIT 100", proto
    )
    return templates.TemplateResponse(request, "sessions.html", {
        "sessions": sessions, "protocol": proto,
    })


@app.get("/sessions/{session_id}", response_class=HTMLResponse)
async def session_detail_page(request: Request, session_id: str):
    session = await fetch_row(
        "SELECT * FROM sessions WHERE id = $1", session_id
    )
    if not session:
        return HTMLResponse("Session not found", status_code=404)
    actions = await fetch_rows(
        "SELECT * FROM session_actions WHERE session_id = $1 ORDER BY action_seq, id", session_id
    )
    return templates.TemplateResponse(request, "session_detail.html", {
        "session": session, "actions": actions,
    })


@app.get("/attackers", response_class=HTMLResponse)
async def attackers_page(request: Request):
    attackers = await fetch_rows(
        "SELECT id, src_ip, username, country, city, protocols, total_connections, total_commands, "
        "first_seen, last_seen FROM attackers ORDER BY last_seen DESC NULLS LAST LIMIT 100"
    )
    return templates.TemplateResponse(request, "attackers.html", {"attackers": attackers})


@app.get("/attackers/{ip}", response_class=HTMLResponse)
async def attacker_profile_page(request: Request, ip: str):
    attacker = await fetch_row("SELECT * FROM attackers WHERE src_ip = $1", ip)
    if not attacker:
        return HTMLResponse("Attacker not found", status_code=404)
    sessions = await fetch_rows(
        "SELECT id, username, protocol, commands_count, malicious_count, start_time, duration_seconds "
        "FROM sessions WHERE src_ip = $1 ORDER BY start_time DESC NULLS LAST LIMIT 50", ip
    )
    return templates.TemplateResponse(request, "attacker_profile.html", {
        "attacker": attacker, "sessions": sessions,
    })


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
        ORDER BY attempts DESC, last_seen DESC LIMIT 200
    """, proto)
    return templates.TemplateResponse(request, "credentials.html", {
        "credentials": creds, "protocol": proto,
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
        ORDER BY a.created_at DESC LIMIT 50
    """)
    files = await fetch_rows("""
        SELECT a.session_id, s.src_ip, s.protocol, a.action_type, a.details, a.created_at
        FROM session_actions a JOIN sessions s ON s.id = a.session_id
        WHERE a.action_type IN ('file_upload', 'file_download')
        ORDER BY a.created_at DESC LIMIT 50
    """)
    return templates.TemplateResponse(request, "captures.html", {
        "mails": mails, "queries": queries, "files": files,
    })


@app.get("/rl", response_class=HTMLResponse)
async def rl_stats_page(request: Request):
    rl_actions = await fetch_rows(
        "SELECT a.command, a.rl_action, a.rl_pattern, a.is_malicious, a.action_seq, a.session_id, "
        "a.created_at, s.protocol "
        "FROM session_actions a JOIN sessions s ON s.id = a.session_id "
        "WHERE a.rl_action IS NOT NULL AND a.rl_action != '' "
        "ORDER BY a.created_at DESC NULLS LAST LIMIT 200"
    )
    action_counts = await fetch_rows(
        "SELECT s.protocol, a.rl_action, COUNT(*) as c FROM session_actions a "
        "JOIN sessions s ON s.id = a.session_id "
        "WHERE a.rl_action IS NOT NULL AND a.rl_action != '' "
        "GROUP BY s.protocol, a.rl_action ORDER BY s.protocol, c DESC"
    )
    return templates.TemplateResponse(request, "rl_stats.html", {
        "rl_actions": rl_actions, "action_counts": action_counts,
    })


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
