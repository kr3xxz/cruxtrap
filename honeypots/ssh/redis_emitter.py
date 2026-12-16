"""Redis event emitter — emits events in CRUXTRAP's Cowrie-compatible format.

Event stream: honeypot:events  (read by pipeline/enricher.py)
Session streams: honeypot:session:ssh:{session_id} and honeypot:session:actions (read by pipeline/session_recorder.py)

The event format matches what Cowrie's redis.py output plugin produces,
so the pipeline (enricher, correlator, session_recorder, etc.) works unchanged.
"""

import json

try:
    import infra
except ImportError:  # pragma: no cover
    infra = None
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

HEALTHCHECK_SOURCES = frozenset({"127.0.0.1", "::1", "localhost", "0.0.0.0"})

EVENT_TYPE_MAP = {
    "session.connect": "cowrie.session.connect",
    "session.closed": "cowrie.session.closed",
    "login.success": "cowrie.login.success",
    "login.failed": "cowrie.login.failed",
    "command.input": "cowrie.command.input",
    "keystroke.input": "cowrie.keystroke.input",
    "session.params": "cowrie.session.params",
}


def classify_origin(src_ip: str) -> str:
    return "healthcheck" if src_ip in HEALTHCHECK_SOURCES else "attacker"


class RedisEmitter:
    def __init__(self, redis_client, stream: str = "honeypot:events"):
        self._redis = redis_client
        self._stream = stream

    async def emit_event(
        self,
        event_type: str,
        src_ip: str,
        src_port: int,
        raw: str,
        data: Optional[Dict[str, Any]] = None,
    ):
        cowrie_type = EVENT_TYPE_MAP.get(event_type, event_type)
        stream_event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "ssh",
            "event_type": cowrie_type,
            "src_ip": src_ip,
            "src_port": str(src_port),
            "raw": raw,
            "origin": classify_origin(src_ip),
            "data": json.dumps(data or {}),
        }
        try:
            await self._redis.xadd(self._stream, stream_event, maxlen=100000)
        except Exception as e:
            logger.error("Failed to emit event to %s: %s", self._stream, e)

    async def emit_session_action(
        self,
        session_id: str,
        action_seq: int,
        action_type: str,
        src_ip: str,
        src_port: int,
        data: Dict[str, Any],
        raw: str,
    ):
        action = {
            "session_id": session_id,
            "honeypot": "ssh",
            "src_ip": src_ip,
            "src_port": str(src_port),
            "action_seq": str(action_seq),
            "action_type": action_type,
            "direction": "inbound",
            "data": json.dumps(data),
            "raw": raw,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "origin": classify_origin(src_ip),
        }
        try:
            stream_key = f"honeypot:session:ssh:{session_id}"
            pipe = self._redis.pipeline(transaction=False)
            pipe.xadd(stream_key, action, maxlen=10000, approximate=True)
            pipe.expire(stream_key, 24 * 3600)  # live-tail only; don't grow forever
            pipe.xadd("honeypot:session:actions", action, maxlen=100000, approximate=True)
            await pipe.execute()
        except Exception as e:
            logger.error("Failed to emit session action: %s", e)

    async def emit_session_connect(self, session_id: str, src_ip: str, src_port: int):
        data = {"session": session_id, "src_ip": src_ip, "src_port": src_port}
        await self.emit_event(
            "session.connect",
            src_ip, src_port,
            f"Connection from {src_ip}:{src_port}",
            data,
        )
        await self.emit_session_action(
            session_id, 1, "connection",
            src_ip, src_port, data,
            f"Connection from {src_ip}:{src_port}",
        )

    async def emit_login_failed(self, session_id: str, src_ip: str, src_port: int, username: str, password: str):
        data = {"session": session_id, "username": username, "password": password}
        await self.emit_event(
            "login.failed",
            src_ip, src_port,
            f"login attempt [{username}/{password}] failed",
            data,
        )
        await self.emit_session_action(
            session_id, 0, "login_failure",
            src_ip, src_port, data,
            f"login attempt [{username}/{password}] failed",
        )

    async def emit_login_success(self, session_id: str, src_ip: str, src_port: int, username: str, password: str) -> dict:
        """Returns the breadcrumb/staff tags so the session can mark the attacker as human."""
        tags = infra.credential_tags(username, password, "ssh") if infra and password else {}
        data = {"session": session_id, "username": username, "password": password, **tags}
        if tags.get("breadcrumb"):
            data["is_malicious"] = True
        await self.emit_event(
            "login.success",
            src_ip, src_port,
            f"login attempt [{username}/{password}] succeeded",
            data,
        )
        await self.emit_session_action(
            session_id, 0, "login_success",
            src_ip, src_port, data,
            f"login attempt [{username}/{password}] succeeded",
        )
        return tags

    async def emit_command(
        self,
        session_id: str,
        src_ip: str,
        src_port: int,
        username: str,
        command: str,
        action: str,
        pattern: str,
        is_malicious: bool,
        **extra,
    ):
        data = {
            "session": session_id,
            "username": username,
            "command": command,
            "input": command,
            "rl_action": action,
            "rl_pattern": pattern,
            "rl_state": extra.get("state", ""),
            "policy": extra.get("policy", "learning"),
            "host": extra.get("host", ""),
            "is_malicious": str(is_malicious),
        }
        await self.emit_event(
            "command.input",
            src_ip, src_port,
            f"input: {command}",
            data,
        )
        await self.emit_session_action(
            session_id, 0, "command",
            src_ip, src_port, data,
            f"input: {command}",
        )

    async def emit_lateral(self, session_id: str, src_ip: str, src_port: int, event: dict):
        data = {"session": session_id, **event}
        raw = f"ssh {event.get('username')}@{event.get('to_host')} ({'ok' if event.get('success') else event.get('reason', 'failed')})"
        await self.emit_event("lateral_movement", src_ip, src_port, raw, data)

    async def emit_session_closed(self, session_id: str, src_ip: str, src_port: int):
        data = {"session": session_id}
        await self.emit_event(
            "session.closed",
            src_ip, src_port,
            "Connection closed",
            data,
        )
        await self.emit_session_action(
            session_id, 0, "disconnection",
            src_ip, src_port, data,
            "Connection closed",
        )
