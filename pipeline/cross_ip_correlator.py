"""Cross-IP correlator — correlates activity across different IPs."""

import hashlib

POLL_INTERVAL = 60
SIMILARITY_THRESHOLD = 0.7


class CrossIPCorrelator:
    def __init__(self) -> None:
        pass

    def process_stream(self) -> None:
        pass


def extract_payload(event: dict) -> str:
    raw = event.get("raw", "")
    if raw:
        return raw
    data_str = event.get("data", "")
    if isinstance(data_str, str) and data_str.startswith("{"):
        import json
        data = json.loads(data_str)
        command = data.get("command")
        if command:
            return command
        query = data.get("query")
        if query:
            return query
    return event.get("event_type", "")


def hash_payload(payload: str) -> str:
    return hashlib.md5(payload.encode()).hexdigest()[:16]