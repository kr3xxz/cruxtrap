"""API key authentication middleware + dependency."""

import os
import secrets
import logging
from typing import Optional
from fastapi import Request, HTTPException, Security
from fastapi.security import APIKeyHeader

logger = logging.getLogger("api.auth")

API_KEY_REQUIRED = os.environ.get("API_KEY_REQUIRED", "false").lower() == "true"
API_KEY_HEADER = os.environ.get("API_KEY_HEADER", "X-API-Key")

HEADER_SCHEME = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)

_api_key: Optional[str] = None


def _get_api_key() -> str:
    global _api_key
    if _api_key is not None:
        return _api_key
    key = os.environ.get("API_KEY", "")
    if not key and API_KEY_REQUIRED:
        key = secrets.token_urlsafe(32)
        logger.warning("No API_KEY set — generated random key: %s", key)
    _api_key = key
    return key


async def verify_api_key(
    request: Request,
    api_key_header: Optional[str] = Security(HEADER_SCHEME),
) -> None:
    """Dependency that verifies API key if API_KEY_REQUIRED is true."""
    if not API_KEY_REQUIRED:
        return
    key = _get_api_key()
    if not key:
        return
    if api_key_header is None:
        raise HTTPException(status_code=401, detail="Missing API key")
    if not secrets.compare_digest(api_key_header, key):
        raise HTTPException(status_code=403, detail="Invalid API key")


EXCLUDED_PATHS = {
    "/api/health",
    "/api/metrics",
    "/ws",
    "/docs",
    "/openapi.json",
    "/redoc",
}
EXCLUDED_PREFIXES = {"/metrics"}


async def api_key_middleware(request: Request, call_next):
    """Middleware that applies API key check to all requests except excluded paths."""
    path = request.url.path
    if path in EXCLUDED_PATHS or any(path.startswith(p) for p in EXCLUDED_PREFIXES):
        return await call_next(request)
    if API_KEY_REQUIRED:
        key = _get_api_key()
        if key:
            provided = request.headers.get(API_KEY_HEADER, "")
            if not secrets.compare_digest(provided, key):
                raise HTTPException(status_code=403, detail="Invalid API key")
    return await call_next(request)
