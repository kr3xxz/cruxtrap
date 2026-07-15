"""Shared utilities for pipeline components.

Provides:
  - JSON field parsing/normalization
  - Boolean/numeric field coercion
  - Timer context manager for latency tracking
  - Event flattening for Redis
"""

from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any


def parse_json_field(value: Any) -> Any:
    """Parse a JSON field that may be a string, dict, list, or None."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value
    return value


def parse_numeric(value: Any) -> int | float | None:
    """Parse a numeric field that may be a string or number."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        try:
            return float(value) if "." in value else int(value)
        except (ValueError, TypeError):
            return None
    return None


def parse_bool(value: Any) -> bool | None:
    """Parse a boolean field that may be a string, bool, or int."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in ("true", "1", "yes")
    if isinstance(value, int):
        return bool(value)
    return None


def parse_timestamp(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp string into a datetime object."""
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo is not None else value
    if isinstance(value, str) and value:
        from datetime import datetime as dt_mod
        try:
            ts = dt_mod.fromisoformat(value)
            return ts.replace(tzinfo=None) if ts.tzinfo is not None else ts
        except (ValueError, TypeError):
            return None
    if value:
        return datetime.now(timezone.utc)
    return None


def normalize_event(event: dict) -> dict:
    """Normalize common fields in an enriched event dict.

    Handles JSON-parsing of nested fields, boolean coercion,
    and numeric coercion. Returns a new dict.
    """
    result = dict(event)

    # Parse JSON fields
    for key in ("data",):
        result[key] = parse_json_field(result.get(key))

    # Parse numeric fields
    for key in ("src_port", "abuse_confidence", "confidence", "anomaly_score"):
        val = result.get(key)
        if isinstance(val, str):
            parsed = parse_numeric(val)
            if parsed is not None:
                result[key] = parsed

    # Parse boolean fields
    for key in ("is_tor", "is_proxy", "is_scanner", "is_anomaly"):
        val = result.get(key)
        if isinstance(val, str):
            result[key] = parse_bool(val) or False

    return result


def flatten_event(event: dict) -> dict[str, str]:
    """Flatten an event dict for Redis stream storage (all values must be strings)."""
    result: dict[str, str] = {}
    for k, v in event.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, datetime):
            result[k] = v.isoformat()
        elif v is None:
            result[k] = ""
        elif isinstance(v, bool):
            result[k] = "true" if v else "false"
        else:
            result[k] = str(v)
    return result


@contextmanager
def track_duration():
    """Context manager yielding a callback that returns elapsed seconds.

    Usage:
        with track_duration() as elapsed:
            do_work()
        logger.info("took %s seconds", round(elapsed(), 3))
    """
    start = time.monotonic()
    def _elapsed() -> float:
        return time.monotonic() - start
    yield _elapsed


def generate_id() -> str:
    return str(uuid.uuid4())


__all__ = [
    "parse_json",
    "parse_numeric",
    "parse_bool",
    "parse_timestamp",
    "normalize_event",
    "flatten_event",
    "track_duration",
    "generate_id",
]