"""FastAPI application entrypoint."""
import os
import time
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import make_asgi_app, Counter, Histogram, generate_latest
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from api.dependencies import deps
from api.websocket import manager
from api.routers import attacks, dashboard, ml, threat_intel, correlation, canary, blocking, attackers_reputation, forecast, federation, payloads, geo, waf, sessions, attackers

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s %(message)s",
)
logger = logging.getLogger("api")

START_TIME = time.time()

# Prometheus metrics
REQUEST_COUNT = Counter("api_requests_total", "Total API requests", ["method", "endpoint"])
WS_CONNECTIONS = Counter("api_ws_connections_total", "Total WebSocket connections")


# Rate limiter
limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting API server...")
    await deps.initialize()
    logger.info("API dependencies initialized")
    yield
    await deps.close()
    logger.info("API server stopped")


app = FastAPI(
    title="CruXTrap API",
    version="1.0.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Prometheus metrics
metrics_app = make_asgi_app()
app.mount("/metrics", metrics_app)

# Include routers
app.include_router(attacks.router)
app.include_router(dashboard.router)
app.include_router(ml.router)
app.include_router(threat_intel.router)
app.include_router(correlation.router)
app.include_router(canary.router)
app.include_router(blocking.router)
app.include_router(attackers_reputation.router)
app.include_router(forecast.router)
app.include_router(federation.router)
app.include_router(payloads.router)
app.include_router(geo.router)
app.include_router(waf.router)
app.include_router(sessions.router)
app.include_router(attackers.router)


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "version": "1.0.0",
        "uptime": time.time() - START_TIME,
        "services": {
            "postgres": "connected" if deps.pg else "disconnected",
            "redis": "connected" if deps.redis else "disconnected",
            "ml": "loaded" if deps.ml and deps.ml._loaded else "unavailable",
        },
    }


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
    return generate_latest()


@app.middleware("http")
async def metrics_middleware(request, call_next):
    REQUEST_COUNT.labels(method=request.method, endpoint=request.url.path).inc()
    response = await call_next(request)
    return response
