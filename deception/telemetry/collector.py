"""
CRUXTRAP Deception Platform — Telemetry Collector & Event Normalizer.

Provides Redis-backed telemetry emission and a cross-honeypot event
normalizer that produces a standardised event schema.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from enum import Enum
from typing import Any

import redis.asyncio as aioredis

from deception.core.base import TelemetryCollector as TelemetryCollectorABC
from deception.core.config import DeceptionConfig
from deception.core.types import (
    AttackPhase,
    EventType,
    HoneypotProtocol,
    Severity,
)

logger = logging.getLogger("deception.telemetry.collector")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
REDIS_DB = int(os.environ.get("REDIS_TELEMETRY_DB", 0))
EVENTS_STREAM = "honeypot:events"
ALERTS_STREAM = "honeypot:alerts"


# ── Serialisation helpers ──────────────────────────────────────────


def _serialise_for_stream(data: dict) -> dict[str, str]:
    """Flatten *data* into a dict of strings suitable for ``XADD``."""
    result: dict[str, str] = {}
    for k, v in data.items():
        if isinstance(v, (dict, list)):
            result[k] = json.dumps(v)
        elif isinstance(v, Enum):
            result[k] = v.value
        elif v is None:
            result[k] = ""
        else:
            result[k] = str(v)
    return result


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Event type → attack phase mapping (simple) ─────────────────────


_EVENT_PHASE_MAP: dict[EventType, AttackPhase] = {
    EventType.CONNECTION: AttackPhase.INITIAL_ACCESS,
    EventType.DISCONNECTION: AttackPhase.INITIAL_ACCESS,
    EventType.AUTHENTICATION: AttackPhase.CREDENTIAL_ACCESS,
    EventType.AUTH_SUCCESS: AttackPhase.CREDENTIAL_ACCESS,
    EventType.AUTH_FAILURE: AttackPhase.CREDENTIAL_ACCESS,
    EventType.COMMAND: AttackPhase.EXECUTION,
    EventType.COMMAND_OUTPUT: AttackPhase.EXECUTION,
    EventType.FILE_UPLOAD: AttackPhase.COLLECTION,
    EventType.FILE_DOWNLOAD: AttackPhase.EXFILTRATION,
    EventType.FILE_DELETE: AttackPhase.IMPACT,
    EventType.FILE_READ: AttackPhase.COLLECTION,
    EventType.FILE_WRITE: AttackPhase.IMPACT,
    EventType.FILE_LIST: AttackPhase.DISCOVERY,
    EventType.DIRECTORY_LIST: AttackPhase.DISCOVERY,
    EventType.DIRECTORY_CHANGE: AttackPhase.DISCOVERY,
    EventType.PROCESS_LIST: AttackPhase.DISCOVERY,
    EventType.PROCESS_START: AttackPhase.EXECUTION,
    EventType.PROCESS_KILL: AttackPhase.IMPACT,
    EventType.NETWORK_CONNECT: AttackPhase.LATERAL_MOVEMENT,
    EventType.NETWORK_LISTEN: AttackPhase.PERSISTENCE,
    EventType.NETWORK_SCAN: AttackPhase.RECONNAISSANCE,
    EventType.ENV_GET: AttackPhase.DISCOVERY,
    EventType.ENV_SET: AttackPhase.EXECUTION,
    EventType.REGISTRY_READ: AttackPhase.DISCOVERY,
    EventType.REGISTRY_WRITE: AttackPhase.PERSISTENCE,
    EventType.DB_QUERY: AttackPhase.DISCOVERY,
    EventType.DB_TABLE_LIST: AttackPhase.DISCOVERY,
    EventType.HTTP_REQUEST: AttackPhase.INITIAL_ACCESS,
    EventType.HTTP_RESPONSE: AttackPhase.INITIAL_ACCESS,
    EventType.DNS_QUERY: AttackPhase.RECONNAISSANCE,
    EventType.SERVICE_START: AttackPhase.PERSISTENCE,
    EventType.SERVICE_STOP: AttackPhase.IMPACT,
    EventType.CRON_ADD: AttackPhase.PERSISTENCE,
    EventType.SSH_KEY_ACCESS: AttackPhase.CREDENTIAL_ACCESS,
    EventType.SSH_KEY_WRITE: AttackPhase.PERSISTENCE,
    EventType.K8S_API_CALL: AttackPhase.DISCOVERY,
    EventType.CLOUD_METADATA_QUERY: AttackPhase.DISCOVERY,
    EventType.GIT_OPERATION: AttackPhase.DISCOVERY,
    EventType.JENKINS_BUILD: AttackPhase.EXECUTION,
    EventType.NAS_FILE_ACCESS: AttackPhase.COLLECTION,
    EventType.VPN_CONNECT: AttackPhase.LATERAL_MOVEMENT,
    EventType.SCREENSHOT: AttackPhase.COLLECTION,
    EventType.KEYSTROKE_LOG: AttackPhase.COLLECTION,
    EventType.CLIPBOARD_READ: AttackPhase.COLLECTION,
    EventType.TOKEN_STEAL: AttackPhase.CREDENTIAL_ACCESS,
    EventType.CONFIG_ACCESS: AttackPhase.DISCOVERY,
    EventType.BACKUP_ACCESS: AttackPhase.COLLECTION,
    EventType.TUNNEL_START: AttackPhase.COMMAND_AND_CONTROL,
    EventType.PROXY_SETUP: AttackPhase.COMMAND_AND_CONTROL,
    EventType.C2_BEACON: AttackPhase.COMMAND_AND_CONTROL,
    EventType.DATA_PACK: AttackPhase.EXFILTRATION,
    EventType.DATA_ENCRYPT: AttackPhase.IMPACT,
    EventType.DATA_EXFIL: AttackPhase.EXFILTRATION,
}


def _phase_for_event(event_type: EventType | str) -> str | None:
    if isinstance(event_type, str):
        try:
            event_type = EventType[event_type.upper()]
        except (KeyError, ValueError):
            return None
    phase = _EVENT_PHASE_MAP.get(event_type)
    return phase.name.lower() if phase else None


# ── TelemetryCollector ─────────────────────────────────────────────


class TelemetryCollector(TelemetryCollectorABC):
    """Redis-backed telemetry collector for the CRUXTRAP platform.

    Publishes events, session actions, timeline events, and alerts to
    the appropriate Redis streams so downstream consumers (SIEM, ML
    pipeline, WebSocket broker, …) can process them in real time.
    """

    def __init__(self, config: DeceptionConfig) -> None:
        super().__init__(config=config)
        self._redis: aioredis.Redis | None = None
        self._pending: list[dict[str, Any]] = []
        self._batch_size = getattr(config, "telemetry_batch_size", 50)
        self.logger.info(
            "TelemetryCollector initialised",
            extra={
                "redis_host": REDIS_HOST,
                "redis_port": REDIS_PORT,
                "batch_size": self._batch_size,
            },
        )

    # ── Connection management ──────────────────────────────────────

    async def _get_redis(self) -> aioredis.Redis:
        if self._redis is None:
            self._redis = aioredis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                db=REDIS_DB,
                decode_responses=True,
            )
            await self._redis.ping()
            self.logger.info("Connected to Redis")
        return self._redis

    # ── Core emit ──────────────────────────────────────────────────

    async def emit(self, event: dict[str, Any]) -> None:
        """Publish a single telemetry event to ``honeypot:events``."""
        if "timestamp" not in event:
            event["timestamp"] = _now_iso()
        event.setdefault("honeypot", "unknown")
        event.setdefault("event_type", "generic")

        self._pending.append(event)
        if len(self._pending) >= self._batch_size:
            await self.flush()

        self.logger.debug("Event queued", extra={"event_type": event.get("event_type")})

    async def emit_session_action(
        self,
        session_id: str,
        action_type: EventType | str,
        data: dict[str, Any],
        raw: str,
        direction: str = "inbound",
    ) -> None:
        """Emit a session action to ``honeypot:session:{honeypot}:{session_id}``."""
        redis_conn = await self._get_redis()
        honeypot = data.get("honeypot", "unknown")
        action_type_str = (
            action_type.value if isinstance(action_type, EventType) else action_type
        )
        stream = f"honeypot:session:{honeypot}:{session_id}"

        payload = {
            "timestamp": _now_iso(),
            "session_id": session_id,
            "action_type": action_type_str,
            "direction": direction,
            "data": json.dumps(data),
            "raw": raw,
        }
        await redis_conn.xadd(stream, _serialise_for_stream(payload))
        self.logger.debug(
            "Session action emitted",
            extra={"session_id": session_id, "action_type": action_type_str},
        )

    async def emit_timeline_event(
        self,
        session_id: str,
        phase: AttackPhase | str,
        technique_id: str,
        description: str,
    ) -> None:
        """Emit a timeline event to ``honeypot:timeline:{session_id}``."""
        redis_conn = await self._get_redis()
        stream = f"honeypot:timeline:{session_id}"
        phase_str = phase.value if isinstance(phase, AttackPhase) else phase

        payload = {
            "timestamp": _now_iso(),
            "session_id": session_id,
            "phase": phase_str,
            "technique_id": technique_id,
            "description": description,
        }
        await redis_conn.xadd(stream, _serialise_for_stream(payload))
        self.logger.info(
            "Timeline event emitted",
            extra={
                "session_id": session_id,
                "phase": phase_str,
                "technique_id": technique_id,
            },
        )

    async def emit_attack_event(
        self,
        honeypot: str,
        event_type: EventType | str,
        src_ip: str,
        data: dict[str, Any],
        raw: str,
    ) -> None:
        """Emit a formatted attack event to ``honeypot:events``."""
        event = {
            "timestamp": _now_iso(),
            "honeypot": honeypot,
            "event_type": event_type.value
            if isinstance(event_type, EventType)
            else event_type,
            "src_ip": src_ip,
            "data": data,
            "raw": raw,
        }
        await self.emit(event)

    async def emit_alert(
        self,
        severity: Severity | str,
        alert_type: str,
        ip: str,
        data: dict[str, Any],
    ) -> None:
        """Emit an alert to ``honeypot:alerts``."""
        redis_conn = await self._get_redis()
        severity_str = severity.value if isinstance(severity, Severity) else severity

        payload: dict[str, Any] = {
            "timestamp": _now_iso(),
            "severity": severity_str,
            "alert_type": alert_type,
            "ip": ip,
            "data": data,
        }
        await redis_conn.xadd(ALERTS_STREAM, _serialise_for_stream(payload))
        self.logger.warning(
            "Alert emitted",
            extra={
                "severity": severity_str,
                "alert_type": alert_type,
                "ip": ip,
            },
        )

    async def flush(self) -> None:
        """Flush all buffered events to the Redis stream."""
        if not self._pending:
            return
        redis_conn = await self._get_redis()
        batch = self._pending[:]
        self._pending.clear()

        for event in batch:
            try:
                await redis_conn.xadd(EVENTS_STREAM, _serialise_for_stream(event))
            except Exception:
                self.logger.exception("Failed to emit event", extra={"event": event})

        self.logger.debug("Flushed %d events", len(batch))

    async def close(self) -> None:
        """Flush buffered events and close the Redis connection."""
        try:
            await self.flush()
        except Exception:
            self.logger.exception("Error during pre-close flush")
        if self._redis is not None:
            await self._redis.close()
            self._redis = None
            self.logger.info("Redis connection closed")


# ── EventNormalizer ────────────────────────────────────────────────


class EventNormalizer:
    """Normalises events from different honeypots into a standard schema.

    Every ``normalize_*`` method returns a dictionary with a consistent
    set of top-level fields so downstream consumers (SIEM, ML pipeline,
    timeline builder) can process events from any honeypot uniformly.
    """

    # ── Build helpers ──────────────────────────────────────────────

    @staticmethod
    def _base(
        honeypot: str,
        event_type: EventType | str,
        ip: str,
        port: int = 0,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = {
            "timestamp": _now_iso(),
            "honeypot": honeypot,
            "event_type": event_type.value
            if isinstance(event_type, EventType)
            else event_type,
            "src_ip": ip,
            "src_port": port,
            "data": {},
            "raw": "",
        }
        if session_id is not None:
            base["session_id"] = session_id
        phase = _phase_for_event(event_type)
        if phase is not None:
            base["attack_phase"] = phase
        return base

    @staticmethod
    def _build(
        base: dict[str, Any],
        data: dict[str, Any],
        raw: str,
    ) -> dict[str, Any]:
        base["data"] = data
        base["raw"] = raw
        return base

    # ── Normalisers ────────────────────────────────────────────────

    def normalize_connection(
        self,
        honeypot: str,
        ip: str,
        port: int,
        protocol: HoneypotProtocol | str,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        proto = protocol.value if isinstance(protocol, HoneypotProtocol) else protocol
        base = self._base(honeypot, EventType.CONNECTION, ip, port, session_id)
        return self._build(
            base,
            {"protocol": proto, "port": port},
            f"Inbound {proto} connection from {ip}:{port}",
        )

    def normalize_login(
        self,
        honeypot: str,
        ip: str,
        username: str,
        password: str,
        success: bool,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        event_type = EventType.AUTH_SUCCESS if success else EventType.AUTH_FAILURE
        base = self._base(honeypot, event_type, ip, session_id=session_id)
        return self._build(
            base,
            {"username": username, "password": password, "success": success},
            f"Login {'success' if success else 'failure'} for user '{username}' from {ip}",
        )

    def normalize_command(
        self,
        honeypot: str,
        ip: str,
        command: str,
        output: str,
        working_dir: str,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = self._base(honeypot, EventType.COMMAND, ip, session_id=session_id)
        return self._build(
            base,
            {"command": command, "output": output, "working_dir": working_dir},
            f"Command executed: {command}",
        )

    def normalize_file_operation(
        self,
        honeypot: str,
        ip: str,
        operation: str,
        filename: str,
        path: str,
        size: int,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        op_map: dict[str, EventType] = {
            "upload": EventType.FILE_UPLOAD,
            "download": EventType.FILE_DOWNLOAD,
            "delete": EventType.FILE_DELETE,
            "read": EventType.FILE_READ,
            "write": EventType.FILE_WRITE,
            "list": EventType.FILE_LIST,
        }
        event_type = op_map.get(operation.lower(), EventType.FILE_READ)
        base = self._base(honeypot, event_type, ip, session_id=session_id)
        return self._build(
            base,
            {"operation": operation, "filename": filename, "path": path, "size": size},
            f"File {operation}: {filename} ({size} bytes)",
        )

    def normalize_http_request(
        self,
        honeypot: str,
        ip: str,
        method: str,
        path: str,
        headers: dict[str, str],
        body: str,
        response: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = self._base(honeypot, EventType.HTTP_REQUEST, ip, session_id=session_id)
        return self._build(
            base,
            {
                "method": method,
                "path": path,
                "headers": headers,
                "body": body,
                "response": response or {},
            },
            f"HTTP {method} {path} from {ip}",
        )

    def normalize_db_query(
        self,
        honeypot: str,
        ip: str,
        query: str,
        database: str,
        type: str = "select",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = self._base(honeypot, EventType.DB_QUERY, ip, session_id=session_id)
        return self._build(
            base,
            {"query": query, "database": database, "type": type},
            f"DB {type} query on {database} from {ip}",
        )

    def normalize_network_scan(
        self,
        honeypot: str,
        ip: str,
        target: str,
        ports: list[int],
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = self._base(honeypot, EventType.NETWORK_SCAN, ip, session_id=session_id)
        return self._build(
            base,
            {"target": target, "ports": list(ports)},
            f"Network scan of {target} ports {ports[0]}-{ports[-1] if ports else '?'} from {ip}",
        )

    def normalize_environment_access(
        self,
        honeypot: str,
        ip: str,
        var: str,
        value: str,
        operation: str = "get",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        event_type = EventType.ENV_GET if operation == "get" else EventType.ENV_SET
        base = self._base(honeypot, event_type, ip, session_id=session_id)
        return self._build(
            base,
            {"variable": var, "value": value, "operation": operation},
            f"Environment {operation}: {var}={value}",
        )

    def normalize_dns_query(
        self,
        honeypot: str,
        ip: str,
        query: str,
        type: str = "A",
        response: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        base = self._base(honeypot, EventType.DNS_QUERY, ip, session_id=session_id)
        return self._build(
            base,
            {"query": query, "type": type, "response": response or ""},
            f"DNS {type} query for {query} from {ip}",
        )

    def normalize_service_action(
        self,
        honeypot: str,
        ip: str,
        service: str,
        action: str,
        args: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        event_type = (
            EventType.SERVICE_START if action == "start" else EventType.SERVICE_STOP
        )
        base = self._base(honeypot, event_type, ip, session_id=session_id)
        return self._build(
            base,
            {"service": service, "action": action, "args": args or {}},
            f"Service {action}: {service} from {ip}",
        )
