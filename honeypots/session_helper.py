"""Shared session event helper for honeypots.

Self-contained — no external dependencies. Each honeypot Dockerfile
must COPY this file alongside the honeypot script so the import works.

Telemetry origin is assigned at the earliest possible point.
Downstream components must propagate origin unchanged.
"""

import os
import json
import uuid
import logging
from enum import Enum
from datetime import datetime, timezone
from typing import Optional

import redis.asyncio as aioredis

try:  # the shared fake-company profile (copied next to this file in every image)
    import infra
except ImportError:  # pragma: no cover - only when run outside the project layout
    infra = None

logger = logging.getLogger(__name__)

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
SESSION_STREAM_PREFIX = "honeypot:session"
SESSION_ACTIONS_STREAM = "honeypot:session:actions"
# Per-session streams are for live tailing only; expire them so Redis
# memory doesn't grow with every session ever seen.
SESSION_STREAM_TTL = 24 * 3600
# Main event stream consumed by pipeline/enricher.py
EVENTS_STREAM = "honeypot:events"


class TelemetryOrigin(str, Enum):
    """Immutable origin — assigned once at telemetry generation."""
    ATTACKER = "attacker"
    HEALTHCHECK = "healthcheck"
    SIMULATION = "simulation"
    DEMO = "demo"
    REPLAY = "replay"
    INTEGRATION_TEST = "integration_test"
    INTERNAL = "internal"
    ANALYST = "analyst"
    SYSTEM = "system"


class ActionType(str, Enum):
    CONNECTION = "connection"
    DISCONNECTION = "disconnection"
    AUTHENTICATION = "authentication"
    COMMAND = "command"
    KEYSTROKE = "keystroke"
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    FILE_UPLOAD = "file_upload"
    FILE_DOWNLOAD = "file_download"
    FILE_ACCESS = "file_access"
    QUERY = "query"
    REQUEST = "request"
    RESPONSE = "response"
    PROBE = "probe"
    SCAN = "scan"
    EXPLOIT = "exploit"
    BRUTEFORCE = "bruteforce"
    NEGOTIATION = "negotiation"
    ENUMERATION = "enumeration"
    CREDENTIAL_CAPTURE = "credential_capture"
    C2_BEACON = "c2_beacon"
    DATA_EXFIL = "data_exfil"
    TUNNELING = "tunneling"
    RECON = "recon"
    ERROR = "error"


class Direction(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"
    INTERNAL = "internal"


# Origins that produce sessions (should be tracked by session recorder)
ORIGIN_PRODUCES_SESSION = frozenset({
    TelemetryOrigin.ATTACKER.value,
    TelemetryOrigin.HEALTHCHECK.value,
    TelemetryOrigin.DEMO.value,
    TelemetryOrigin.SIMULATION.value,
    TelemetryOrigin.REPLAY.value,
})

# Origins that represent real external attackers
ORIGIN_IS_ATTACKER = frozenset({
    TelemetryOrigin.ATTACKER.value,
})

# Origins that are internal/infrastructure (excluded from campaigns, alerts)
ORIGIN_IS_INTERNAL = frozenset({
    TelemetryOrigin.HEALTHCHECK.value,
    TelemetryOrigin.DEMO.value,
    TelemetryOrigin.SIMULATION.value,
    TelemetryOrigin.REPLAY.value,
    TelemetryOrigin.INTEGRATION_TEST.value,
    TelemetryOrigin.INTERNAL.value,
    TelemetryOrigin.ANALYST.value,
    TelemetryOrigin.SYSTEM.value,
})


LOCAL_SOURCES = frozenset({"127.0.0.1", "::1", "localhost"})


def origin_for_ip(src_ip: str) -> str:
    """Connections from the container itself are Docker healthchecks."""
    if src_ip in LOCAL_SOURCES:
        return TelemetryOrigin.HEALTHCHECK.value
    return TelemetryOrigin.ATTACKER.value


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
    origin: str = TelemetryOrigin.ATTACKER.value,
) -> dict:
    return {
        "session_id": session_id,
        "honeypot": honeypot,
        "src_ip": src_ip,
        "src_port": src_port or 0,
        "action_seq": action_seq,
        "action_type": action_type.value
        if isinstance(action_type, ActionType)
        else action_type,
        "data": json.dumps(data),
        "raw": raw,
        "direction": direction.value if isinstance(direction, Direction) else direction,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "origin": origin,
    }


def serialize_event(event: dict) -> dict:
    result = {}
    for k, v in event.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, Enum):
            result[k] = v.value
        elif v is None:
            result[k] = ""
        else:
            result[k] = str(v)
    return result


class SessionEmitter:
    """Emits per-action session events to a Redis stream.

    Each honeypot creates one emitter per attacker connection.
    Origin is set here and must propagate unchanged through the pipeline.
    """

    def __init__(
        self,
        honeypot: str,
        src_ip: str,
        src_port: int = 0,
        origin: str = TelemetryOrigin.ATTACKER.value,
    ):
        self.honeypot = honeypot
        self.src_ip = src_ip
        self.src_port = src_port
        self.origin = origin
        self._redis: Optional[aioredis.Redis] = None
        self.session_id = make_session_id(honeypot, src_ip, src_port)
        self._stream_key = session_stream_key(honeypot, self.session_id)
        self._action_seq = 0

    async def ensure_redis(self):
        # redis-py reconnects by itself after a dropped connection; the
        # timeouts stop a stalled Redis from hanging the honeypot's handlers.
        if self._redis is None:
            self._redis = aioredis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                decode_responses=True,
                socket_timeout=2,
                socket_connect_timeout=2,
            )

    async def emit(
        self,
        action_type: ActionType,
        data: dict,
        raw: str = "",
        direction: Direction = Direction.INBOUND,
    ):
        self._action_seq += 1
        await self.ensure_redis()
        event = make_session_event(
            session_id=self.session_id,
            honeypot=self.honeypot,
            src_ip=self.src_ip,
            action_seq=self._action_seq,
            action_type=action_type,
            data=data,
            raw=raw,
            direction=direction,
            src_port=self.src_port,
            origin=self.origin,
        )
        serialized = serialize_event(event)
        # The enricher reads `event_type` + `protocol`; the session action type
        # doubles as the event type so every honeypot shares one vocabulary.
        pipeline_event = dict(serialized)
        pipeline_event["event_type"] = serialized["action_type"]
        pipeline_event["protocol"] = self.honeypot
        try:
            pipe = self._redis.pipeline(transaction=False)
            pipe.xadd(self._stream_key, serialized, maxlen=10000, approximate=True)
            pipe.expire(self._stream_key, SESSION_STREAM_TTL)
            pipe.xadd(SESSION_ACTIONS_STREAM, serialized, maxlen=100000, approximate=True)
            pipe.xadd(EVENTS_STREAM, pipeline_event, maxlen=100000, approximate=True)
            await pipe.execute()
        except Exception as e:
            logger.warning(f"Session emit failed: {e}")

    async def emit_connection(self, **extra_data):
        await self.emit(
            ActionType.CONNECTION, extra_data, f"Connection from {self.src_ip}"
        )

    async def emit_disconnection(self, reason: str = "", **extra_data):
        data = {"reason": reason, **extra_data}
        await self.emit(
            ActionType.DISCONNECTION,
            data,
            f"Disconnection: {reason}",
            direction=Direction.OUTBOUND,
        )

    async def emit_command(self, command: str, **extra_data):
        await self.emit(
            ActionType.COMMAND,
            {"command": command, **extra_data},
            command,
            direction=Direction.OUTBOUND,
        )

    async def emit_login(self, username: str, password: str, success: bool, **extra):
        at = ActionType.LOGIN_SUCCESS if success else ActionType.LOGIN_FAILURE
        data = {"username": username, "password": password, "success": success, **extra}
        if infra is not None and password:
            data.update(infra.credential_tags(username, password, self.honeypot))
        if data.get("breadcrumb"):
            data["is_malicious"] = True  # only someone who read our decoy files knows these
        await self.emit(
            at,
            data,
            f"Login {'success' if success else 'failure'}: {username}/{password}",
        )

    async def emit_keystroke(self, key: str, **extra_data):
        await self.emit(
            ActionType.KEYSTROKE,
            {"key": key, **extra_data},
            key,
            direction=Direction.OUTBOUND,
        )

    async def emit_file_upload(self, filename: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.FILE_UPLOAD,
            {"filename": filename, "size": size, **extra_data},
            f"Upload: {filename} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def emit_file_download(self, filename: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.FILE_DOWNLOAD,
            {"filename": filename, "size": size, **extra_data},
            f"Download: {filename} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def emit_request(
        self,
        method: str,
        path: str,
        headers: dict,
        body: str,
        direction: Direction = Direction.INBOUND,
    ):
        await self.emit(
            ActionType.REQUEST,
            {"method": method, "path": path, "headers": headers, "body": body},
            f"{method} {path}",
            direction=direction,
        )

    async def emit_query(self, query: str, database: str = ""):
        await self.emit(
            ActionType.QUERY,
            {"query": query, "database": database},
            query,
        )

    async def emit_exploit(self, exploit_type: str, payload: str, **extra_data):
        await self.emit(
            ActionType.EXPLOIT,
            {"exploit_type": exploit_type, "payload": payload, **extra_data},
            f"Exploit: {exploit_type}",
        )

    async def emit_scan(self, scan_type: str, target: str, **extra_data):
        await self.emit(
            ActionType.SCAN,
            {"scan_type": scan_type, "target": target, **extra_data},
            f"Scan: {scan_type} -> {target}",
        )

    async def emit_probe(self, probe_type: str, **extra_data):
        await self.emit(
            ActionType.PROBE,
            {"probe_type": probe_type, **extra_data},
            f"Probe: {probe_type}",
        )

    async def emit_credential_capture(
        self, service: str, username: str, password: str, **extra_data
    ):
        await self.emit(
            ActionType.CREDENTIAL_CAPTURE,
            {"service": service, "username": username, "password": password, **extra_data},
            f"Credential capture: {service} -> {username}:{password}",
        )

    async def emit_bruteforce(self, username: str, attempts: int = 1, **extra_data):
        await self.emit(
            ActionType.BRUTEFORCE,
            {"username": username, "attempts": attempts, **extra_data},
            f"Bruteforce: {username} ({attempts} attempts)",
        )

    async def emit_c2_beacon(self, beacon_type: str, payload: str = "", **extra_data):
        await self.emit(
            ActionType.C2_BEACON,
            {"beacon_type": beacon_type, "payload": payload, **extra_data},
            f"C2 Beacon: {beacon_type}",
            direction=Direction.OUTBOUND,
        )

    async def emit_recon(self, recon_type: str, target: str = "", **extra_data):
        await self.emit(
            ActionType.RECON,
            {"recon_type": recon_type, "target": target, **extra_data},
            f"Recon: {recon_type} -> {target}",
        )

    async def emit_file_access(self, filename: str, access_type: str, **extra_data):
        await self.emit(
            ActionType.FILE_ACCESS,
            {"filename": filename, "access_type": access_type, **extra_data},
            f"File access: {filename} ({access_type})",
        )

    async def emit_enumeration(self, enum_type: str, detail: str = "", **extra_data):
        await self.emit(
            ActionType.ENUMERATION,
            {"enum_type": enum_type, "detail": detail, **extra_data},
            f"Enumeration: {enum_type} -> {detail}",
        )

    async def emit_data_exfil(self, data_type: str, size: int = 0, **extra_data):
        await self.emit(
            ActionType.DATA_EXFIL,
            {"data_type": data_type, "size": size, **extra_data},
            f"Data exfil: {data_type} ({size}B)",
            direction=Direction.OUTBOUND,
        )

    async def close(self):
        if self._redis:
            await self._redis.aclose()
            self._redis = None

    def reset_redis(self):
        self._redis = None
