"""Structured exception hierarchy and error handling utilities.

Provides:
  - Domained exception classes (retryable vs non-retryable)
  - Consistent JSON error response format
  - FastAPI exception handlers
  - Error codes for programmatic handling
"""

from __future__ import annotations

import uuid
import logging
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("api.errors")


# ── Error codes ──────────────────────────────────────────────────────────────

class ErrorCode:
    DB_UNAVAILABLE = "DATABASE_UNAVAILABLE"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    AUTH_MISSING = "AUTH_MISSING"
    AUTH_INVALID = "AUTH_INVALID"
    ML_UNAVAILABLE = "ML_UNAVAILABLE"
    INTELLIGENCE_UNAVAILABLE = "INTELLIGENCE_UNAVAILABLE"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    REPLAY_ERROR = "REPLAY_ERROR"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    EMPTY_FILE = "EMPTY_FILE"
    DECOMPRESSION_ERROR = "DECOMPRESSION_ERROR"
    REDIS_UNAVAILABLE = "REDIS_UNAVAILABLE"
    STREAM_PROCESSING_ERROR = "STREAM_PROCESSING_ERROR"
    SERVICE_DEGRADED = "SERVICE_DEGRADED"


# ── Domain exceptions ────────────────────────────────────────────────────────

class AppError(Exception):
    """Base exception for all application errors."""
    code: str = ErrorCode.INTERNAL_ERROR
    status_code: int = 500
    retryable: bool = False

    def __init__(self, message: str = "", *, code: str | None = None, status_code: int | None = None, details: dict | None = None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.details = details or {}


class RetryableError(AppError):
    """Errors that can be safely retried (network, transient DB, etc.)."""
    retryable: bool = True


class NonRetryableError(AppError):
    """Errors that MUST NOT be retried (validation, auth, etc.)."""
    retryable: bool = False


class DatabaseUnavailableError(RetryableError):
    code: str = ErrorCode.DB_UNAVAILABLE
    status_code: int = 503


class RedisUnavailableError(RetryableError):
    code: str = ErrorCode.REDIS_UNAVAILABLE
    status_code: int = 503


class StreamProcessingError(RetryableError):
    code: str = ErrorCode.STREAM_PROCESSING_ERROR
    status_code: int = 500


class MLUnavailableError(NonRetryableError):
    code: str = ErrorCode.ML_UNAVAILABLE
    status_code: int = 503


class NotFoundError(NonRetryableError):
    code: str = ErrorCode.NOT_FOUND
    status_code: int = 404


class ValidationError(NonRetryableError):
    code: str = ErrorCode.VALIDATION_ERROR
    status_code: int = 422


class AuthError(NonRetryableError):
    code: str = ErrorCode.AUTH_INVALID
    status_code: int = 403


# ── Helpers ──────────────────────────────────────────────────────────────────

def raise_error(status_code: int, error: str, code: str):
    raise HTTPException(status_code=status_code, detail={"error": error, "code": code})


def build_error_response(
    status_code: int,
    error: str,
    code: str,
    request_id: str | None = None,
    details: dict | None = None,
) -> JSONResponse:
    content: dict[str, Any] = {"error": error, "code": code}
    if request_id:
        content["request_id"] = request_id
    if details:
        content["details"] = details
    return JSONResponse(status_code=status_code, content=content)


# ── FastAPI exception handlers ───────────────────────────────────────────────

async def http_exception_handler(request: Request, exc: HTTPException):
    """Override FastAPI's default HTTPException handler to use canonical format."""
    detail = exc.detail
    if isinstance(detail, dict) and "error" in detail and "code" in detail:
        content = detail.copy()
    else:
        content = {"error": str(detail), "code": "REQUEST_ERROR"}
    return JSONResponse(status_code=exc.status_code, content=content)


async def global_exception_handler(request: Request, exc: Exception):
    request_id = str(uuid.uuid4())[:8]
    import traceback, sys
    traceback.print_exc()
    print(f"GLOBAL ERROR [{request_id}]: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
    logger.error(
        "Unhandled exception",
        exc_info=True,
        extra={
            "request_id": request_id,
            "exception_type": type(exc).__name__,
            "exception_msg": str(exc),
            "path": str(request.url.path) if hasattr(request, "url") else "",
        },
    )
    return build_error_response(
        status_code=500,
        error="Internal server error",
        code=ErrorCode.INTERNAL_ERROR,
        request_id=request_id,
    )