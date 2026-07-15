"""FastAPI application entrypoint."""

import os
import time
from contextlib import asynccontextmanager

from fastapi import (
    FastAPI,
    WebSocket,
    WebSocketDisconnect,
    Depends,
    Request,
    HTTPException,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import make_asgi_app, Counter, Histogram, generate_latest
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from api.dependencies import deps, get_pg, get_redis
from api.websocket import manager
from api.auth import api_key_middleware, verify_api_key
from api.errors import global_exception_handler, http_exception_handler, ErrorCode
from api.routers import (
    attacks,
    blocked_ips,
    dashboard,
    graph,
    ml,
    threat_intel,
    correlation,
    attackers_reputation,
    sessions,
    attackers,
    investigation,
    health,
    forecast,
)
from logging_config import configure_logging, get_logger

configure_logging()
logger = get_logger("api")

START_TIME = time.time()
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "*")

# Prometheus metrics
REQUEST_COUNT = Counter(
    "api_requests_total", "Total API requests", ["method", "endpoint"]
)
REQUEST_DURATION = Histogram(
    "api_requests_duration_seconds",
    "Request duration in seconds",
    ["method", "endpoint", "status_code"],
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)
WS_CONNECTIONS = Counter("api_ws_connections_total", "Total WebSocket connections")

RATE_LIMIT_ENABLED = os.environ.get("RATE_LIMIT_ENABLED", "false").lower() == "true"
RATE_LIMIT_PER_MINUTE = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60"))

# Rate limiter
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[f"{RATE_LIMIT_PER_MINUTE}/minute"] if RATE_LIMIT_ENABLED else [],
)

MAX_REQUEST_BODY = int(os.environ.get("MAX_REQUEST_BODY", "10485760"))  # 10MB


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting API server...")
    await deps.initialize()
    logger.info("API dependencies initialized")
    yield
    await deps.close()
    logger.info("API server stopped")


app = FastAPI(
    title="CRUXTRAP API",
    version="1.0.0",
    lifespan=lifespan,
)

if RATE_LIMIT_ENABLED:
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# Exception handlers for consistent JSON error format
@app.exception_handler(HTTPException)
async def custom_http_handler(request: Request, exc: HTTPException):
    return await http_exception_handler(request, exc)


@app.exception_handler(Exception)
async def custom_global_handler(request: Request, exc: Exception):
    return await global_exception_handler(request, exc)


cors_origins = CORS_ORIGINS.split(",") if CORS_ORIGINS != "*" else ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True if cors_origins != ["*"] else False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API key authentication middleware
app.middleware("http")(api_key_middleware)

# Mount Prometheus metrics
metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)

# Include routers
app.include_router(attacks.router)
app.include_router(dashboard.router)
app.include_router(ml.router)
app.include_router(threat_intel.router)
app.include_router(correlation.router)
app.include_router(attackers_reputation.router)
app.include_router(sessions.router)
app.include_router(attackers.router)
app.include_router(blocked_ips.router)
app.include_router(investigation.router)
app.include_router(graph.router)
app.include_router(health.router)
app.include_router(forecast.router)



@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    WS_CONNECTIONS.inc()
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Echo for keepalive — we mainly push events
            if data == "ping":
                await websocket.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        manager.disconnect(websocket)


@app.get("/api/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type="text/plain; charset=utf-8")


@app.post("/api/clear-data")
async def clear_all_data(pg=Depends(get_pg), redis=Depends(get_redis), _=Depends(verify_api_key)):
    if pg is None:
        raise HTTPException(
            503, {"error": "Database unavailable", "code": ErrorCode.DB_UNAVAILABLE}
        )
    tables = [
        "attack_events",
        "attacker_campaigns",
        "session_replays",
        "attacker_profiles",
        "attacker_reputation",
    ]
    cleared = []
    for table in tables:
        try:
            await pg.execute(f"DELETE FROM {table}")
            cleared.append(table)
        except Exception as e:
            logger.warning(f"Could not clear {table}: {e}")
    if redis:
        try:
            keys = await redis.keys("dossier:*")
            if keys:
                await redis.delete(*keys)
            cleared.append("redis_dossier_cache")
        except Exception as e:
            logger.warning(f"Could not clear Redis cache: {e}")
    logger.info(f"Cleared data: {', '.join(cleared)}")
    return {"status": "ok", "cleared": cleared}


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    start_time = time.time()
    REQUEST_COUNT.labels(method=request.method, endpoint=request.url.path).inc()
    # Request body size limit
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_REQUEST_BODY:
        return JSONResponse(
            status_code=413,
            content={"error": "Request too large", "code": "PAYLOAD_TOO_LARGE"},
        )
    response = await call_next(request)
    duration = time.time() - start_time
    REQUEST_DURATION.labels(
        method=request.method,
        endpoint=request.url.path,
        status_code=response.status_code,
    ).observe(duration)
    logger.info(
        "access_log",
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        duration=duration,
        ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    # Security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    return response
