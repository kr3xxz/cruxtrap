import os
import logging

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import asyncpg

logger = logging.getLogger("api")

PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

app = FastAPI(title="CRUXTRAP Dashboard")
templates = Jinja2Templates(directory="/app/api/templates")
app.mount("/static", StaticFiles(directory="/app/api/static"), name="static")

@app.get("/favicon.ico")
async def favicon():
    return FileResponse("/app/api/static/favicon.ico")

_pool = None

async def get_pool():
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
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

@app.get("/", response_class=HTMLResponse)
async def stats_page(request: Request):
    total_attackers = await fetch_row("SELECT COUNT(*) as c FROM attackers")
    total_sessions = await fetch_row("SELECT COUNT(*) as c FROM sessions")
    total_commands = await fetch_row("SELECT COALESCE(SUM(commands_count), 0) as c FROM sessions")
    recent_sessions = await fetch_rows(
        "SELECT id, src_ip, username, country, commands_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 20"
    )
    top_attackers = await fetch_rows(
        "SELECT src_ip, country, total_connections, total_commands, last_seen "
        "FROM attackers ORDER BY total_connections DESC LIMIT 10"
    )
    return templates.TemplateResponse("stats.html", {
        "request": request,
        "total_attackers": total_attackers["c"] if total_attackers else 0,
        "total_sessions": total_sessions["c"] if total_sessions else 0,
        "total_commands": total_commands["c"] if total_commands else 0,
        "recent_sessions": recent_sessions,
        "top_attackers": top_attackers,
    })

@app.get("/sessions", response_class=HTMLResponse)
async def sessions_page(request: Request):
    sessions = await fetch_rows(
        "SELECT id, src_ip, username, country, commands_count, login_attempts, login_success, "
        "start_time, end_time, duration_seconds FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 100"
    )
    return templates.TemplateResponse("sessions.html", {"request": request, "sessions": sessions})

@app.get("/sessions/{session_id}", response_class=HTMLResponse)
async def session_detail_page(request: Request, session_id: str):
    session = await fetch_row(
        "SELECT * FROM sessions WHERE id = $1", session_id
    )
    actions = await fetch_rows(
        "SELECT * FROM session_actions WHERE session_id = $1 ORDER BY action_seq", session_id
    )
    if not session:
        return HTMLResponse("Session not found", status_code=404)
    return templates.TemplateResponse("session_detail.html", {
        "request": request, "session": session, "actions": actions,
    })

@app.get("/attackers", response_class=HTMLResponse)
async def attackers_page(request: Request):
    attackers = await fetch_rows(
        "SELECT id, src_ip, username, country, city, total_connections, total_commands, "
        "first_seen, last_seen FROM attackers ORDER BY last_seen DESC NULLS LAST LIMIT 100"
    )
    return templates.TemplateResponse("attackers.html", {"request": request, "attackers": attackers})

@app.get("/attackers/{ip}", response_class=HTMLResponse)
async def attacker_profile_page(request: Request, ip: str):
    attacker = await fetch_row("SELECT * FROM attackers WHERE src_ip = $1", ip)
    sessions = await fetch_rows(
        "SELECT id, username, commands_count, start_time, duration_seconds "
        "FROM sessions WHERE src_ip = $1 ORDER BY start_time DESC NULLS LAST LIMIT 50", ip
    )
    if not attacker:
        return HTMLResponse("Attacker not found", status_code=404)
    return templates.TemplateResponse("attacker_profile.html", {
        "request": request, "attacker": attacker, "sessions": sessions,
    })

@app.get("/rl", response_class=HTMLResponse)
async def rl_stats_page(request: Request):
    rl_actions = await fetch_rows(
        "SELECT command, rl_action, rl_pattern, is_malicious, action_seq, session_id, created_at "
        "FROM session_actions WHERE rl_action IS NOT NULL AND rl_action != '' "
        "ORDER BY created_at DESC NULLS LAST LIMIT 200"
    )
    action_counts = await fetch_rows(
        "SELECT rl_action, COUNT(*) as c FROM session_actions "
        "WHERE rl_action IS NOT NULL AND rl_action != '' GROUP BY rl_action ORDER BY c DESC"
    )
    return templates.TemplateResponse("rl_stats.html", {
        "request": request, "rl_actions": rl_actions, "action_counts": action_counts,
    })

@app.get("/api/stats")
async def api_stats():
    total_attackers = await fetch_row("SELECT COUNT(*) as c FROM attackers")
    total_sessions = await fetch_row("SELECT COUNT(*) as c FROM sessions")
    total_commands = await fetch_row("SELECT COALESCE(SUM(commands_count), 0) as c FROM sessions")
    recent = await fetch_rows(
        "SELECT id, src_ip, username, country, commands_count, start_time, duration_seconds "
        "FROM sessions ORDER BY start_time DESC NULLS LAST LIMIT 5"
    )
    return {
        "total_attackers": total_attackers["c"] if total_attackers else 0,
        "total_sessions": total_sessions["c"] if total_sessions else 0,
        "total_commands": total_commands["c"] if total_commands else 0,
        "recent": [
            {
                "id": r["id"],
                "src_ip": r["src_ip"],
                "username": r["username"],
                "country": r["country"],
                "commands_count": r["commands_count"],
                "start_time": r["start_time"].isoformat() if r["start_time"] else None,
                "duration_seconds": r["duration_seconds"],
            }
            for r in recent
        ],
    }
