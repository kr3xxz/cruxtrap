"""Shared error handling utilities and error codes."""
import uuid
from typing import Optional

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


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


def error_response(status_code: int, error: str, code: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "code": code},
    )


def raise_error(status_code: int, error: str, code: str):
    raise HTTPException(status_code=status_code, detail={"error": error, "code": code})


async def http_exception_handler(request: Request, exc: HTTPException):
    """Override FastAPI's default HTTPException handler to use canonical format."""
    detail = exc.detail
    if isinstance(detail, dict) and "error" in detail and "code" in detail:
        content = detail
    else:
        content = {"error": str(detail), "code": "REQUEST_ERROR"}
    return JSONResponse(status_code=exc.status_code, content=content)


async def global_exception_handler(request: Request, exc: Exception):
    request_id = str(uuid.uuid4())[:8]
    import logging
    logging.getLogger("api").error(
        f"request_id={request_id} unhandled {type(exc).__name__}: {exc}",
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "code": ErrorCode.INTERNAL_ERROR,
            "request_id": request_id,
        },
    )
