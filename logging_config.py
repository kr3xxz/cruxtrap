"""Centralized structured logging configuration using structlog.

Every service uses this module for consistent:
  - Timestamp (ISO 8601)
  - Trace/request IDs via contextvars
  - Structured fields (component, operation, duration, severity, outcome)
  - JSON output in production, console in development
  - Automatic exception info formatting
"""

import os
import logging
import uuid
from contextvars import ContextVar

import structlog

trace_id_var: ContextVar[str] = ContextVar("trace_id", default="")

_ENV = os.environ.get("ENVIRONMENT", "development")
_IS_PROD = _ENV == "production"


def _add_trace_id(logger: logging.Logger, method_name: str, event_dict: dict) -> dict:
    event_dict.setdefault("trace_id", trace_id_var.get())
    return event_dict


def _add_component(logger: logging.Logger, method_name: str, event_dict: dict) -> dict:
    return event_dict


def configure_logging():
    timestamper = structlog.processors.TimeStamper(fmt="iso", key="timestamp")

    structlog.configure_once(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            _add_trace_id,
            structlog.stdlib.PositionalArgumentsFormatter(),
            timestamper,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    renderer = (
        structlog.processors.JSONRenderer()
        if _IS_PROD
        else structlog.dev.ConsoleRenderer()
    )

    handler = logging.StreamHandler()
    handler.setFormatter(structlog.stdlib.ProcessorFormatter(processor=renderer))

    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    root.addHandler(handler)
    root.setLevel(logging.INFO)


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)


def bind_trace_id(logger: structlog.stdlib.BoundLogger, trace_id: str | None = None) -> structlog.stdlib.BoundLogger:
    if not trace_id:
        trace_id = uuid.uuid4().hex[:12]
    trace_id_var.set(trace_id)
    return logger.bind(trace_id=trace_id)


def bind_component(logger: structlog.stdlib.BoundLogger, component: str) -> structlog.stdlib.BoundLogger:
    return logger.bind(component=component)