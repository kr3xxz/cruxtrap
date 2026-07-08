"""Event validation utilities for the pipeline."""

REQUIRED_FIELDS = {"timestamp", "honeypot", "event_type", "src_ip"}


def validate_event(event: dict) -> bool:
    return REQUIRED_FIELDS.issubset(event.keys())