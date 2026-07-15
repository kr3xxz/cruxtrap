"""Session event types and helpers for per-action attacker session recording.

Every honeypot emits per-action events to Redis streams during an attacker's session.
The SessionRecorder pipeline component aggregates these into complete session records.

Stream naming: honeypot:session:{honeypot}:{session_id}
"""

from enum import Enum
from typing import Optional
from datetime import datetime, timezone
import json
import uuid
import logging

logger = logging.getLogger("pipeline.session_events")

SESSION_STREAM_PREFIX = "honeypot:session"


class ActionType(str, Enum):
    CONNECTION = "connection"
    DISCONNECTION = "disconnection"
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    COMMAND = "command"
    KEYSTROKE = "keystroke"
    REQUEST = "request"
    RESPONSE = "response"
    FILE_DOWNLOAD = "file_download"
    FILE_UPLOAD = "file_upload"
    FILE_ACCESS = "file_access"
    FILE_DELETE = "file_delete"
    QUERY = "query"
    AUTH_ATTEMPT = "auth_attempt"
    CONFIG_ACCESS = "config_access"
    NEGOTIATION = "negotiation"
    CREDENTIAL_CAPTURE = "credential_capture"
    NAMED_PIPE = "named_pipe"
    ERROR = "error"
    PROBE = "probe"
    SCAN = "scan"
    ENUMERATION = "enumeration"
    EXPLOIT = "exploit"
    PAYLOAD_DELIVERY = "payload_delivery"
    C2_BEACON = "c2_beacon"
    LATERAL_MOVE = "lateral_move"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"
    DATA_EXFIL = "data_exfil"


class Direction(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"


def make_session_id(honeypot: str, src_ip: str, src_port: int) -> str:
    raw = f"{honeypot}:{src_ip}:{src_port}:{datetime.now(timezone.utc).timestamp()}"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, raw))


def session_stream_key(honeypot: str, session_id: str) -> str:
    return f"{SESSION_STREAM_PREFIX}:{honeypot}:{session_id}"


def make_session_event(
    session_id: str,
    honeypot: str,
    src_ip: str,
    action_seq: int,
    action_type: ActionType,
    data: dict,
    raw: str,
    direction: Direction = Direction.INBOUND,
    src_port: Optional[int] = None,
) -> dict:
    return {
        "session_id": session_id,
        "honeypot": honeypot,
        "src_ip": src_ip,
        "src_port": str(src_port or 0),
        "action_seq": str(action_seq),
        "action_ts": datetime.now(timezone.utc).isoformat(),
        "action_type": action_type.value,
        "direction": direction.value,
        "data": json.dumps(data),
        "raw": raw,
    }


def serialize_event(event: dict) -> dict:
    return {
        k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
        for k, v in event.items()
    }


def deserialize_event(event_data: dict) -> dict:
    result = {}
    for k, v in event_data.items():
        try:
            result[k] = json.loads(v) if isinstance(v, str) else v
        except (json.JSONDecodeError, TypeError):
            result[k] = v
    return result
