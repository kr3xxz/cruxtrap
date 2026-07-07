"""Health check endpoints — liveness, readiness, detailed health, and service status."""

import time

from fastapi import APIRouter

from api.dependencies import deps

router = APIRouter(prefix="/api/health", tags=["health"])

SERVICES = [
    "postgres",
    "redis",
    "ml",
    "intelligence",
    "cruxtrap-ssh",
    "cruxtrap-http",
    "cruxtrap-ftp",
    "cruxtrap-mysql",
    "cruxtrap-telnet",
    "cruxtrap-rdp",
    "cruxtrap-smb",
    "cruxtrap-redis",
    "cruxtrap-es",
    "cruxtrap-conpot",
    "cruxtrap-docker-api",
    "cruxtrap-smtp",
    "waf",
    "pipeline",
    "api",
    "dashboard",
]

INTERNAL_SERVICES = {
    "postgres": lambda: "connected" if deps.pg else "disconnected",
    "redis": lambda: "connected" if deps.redis else "disconnected",
    "ml": lambda: "loaded" if deps.ml and deps.ml._loaded else "unavailable",
    "intelligence": lambda: "loaded" if deps.intelligence else "unavailable",
}


def _internal_status() -> dict[str, str]:
    result = {}
    for name, check_fn in INTERNAL_SERVICES.items():
        try:
            result[name] = check_fn()
        except Exception:
            result[name] = "error"
    return result


@router.get("/live")
async def liveness():
    return {"status": "alive"}


@router.get("/ready")
async def readiness():
    internal = _internal_status()
    ready = all(v in ("connected", "loaded") for v in internal.values())
    return {"status": "ready" if ready else "not_ready", "services": internal}


@router.get("")
async def detailed_health():
    import api.main as _main

    internal = _internal_status()
    return {
        "status": "ok",
        "version": "1.0.0",
        "uptime": time.time() - _main.START_TIME,
        "services": internal,
    }


@router.get("/services")
async def service_status():
    internal = _internal_status()
    external_statuses = {}
    for svc in SERVICES:
        if svc in internal:
            external_statuses[svc] = internal[svc]
        else:
            external_statuses[svc] = "unknown"

    return {
        "services": external_statuses,
        "total": len(SERVICES),
        "available": sum(
            1 for s in external_statuses.values() if s in ("connected", "loaded")
        ),
    }
