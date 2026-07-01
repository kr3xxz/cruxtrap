"""CowrieSessionBridge — translates Cowrie SSH events into session recording events.

Reads the `honeypot:events` stream (filtering for honeypot=ssh / cowrie),
maps Cowrie event types to session ActionTypes, and emits to
`honeypot:session:ssh:{session_id}` streams so SSH sessions become first-class
citizens in the session recording system.
"""
import os
import json
import logging
import asyncio
from typing import Optional
from datetime import datetime

import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.cowrie_bridge")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

# Map Cowrie event types to session action types
COWRIE_EVENT_MAP = {
    "cowrie.session.connect": "connection",
    "cowrie.session.closed": "disconnection",
    "cowrie.login.success": "login_success",
    "cowrie.login.failed": "login_failure",
    "cowrie.command.input": "command",
    "cowrie.command.failed": "command",
    "cowrie.session.file_download": "file_download",
    "cowrie.session.file_upload": "file_upload",
    "cowrie.client.fingerprint": "fingerprint",
    "cowrie.client.version": "client_version",
    "cowrie.direct-tcpip.request": "port_forward",
    "cowrie.direct-tcpip.data": "tunneling",
}


def _make_session_id(src_ip: str, src_port: int) -> str:
    import uuid
    raw = f"ssh:{src_ip}:{src_port}:{datetime.utcnow().timestamp()}"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, raw))


class CowrieSessionBridge:
    """Reads Cowrie events and publishes session events for SSH."""

    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._last_id = "0-0"
        self._sessions: dict[str, dict] = {}
        self._emitters: dict[str, dict] = {}

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
        )

    async def process_stream(self):
        await self.connect()
        logger.info("Cowrie session bridge listening for SSH events...")

        while True:
            try:
                results = await self._redis.xread(
                    {"honeypot:events": self._last_id},
                    count=50,
                    block=2000,
                )

                if not results:
                    await asyncio.sleep(0.5)
                    continue

                for stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        await self._process_event(msg_id, msg_data)
                    self._last_id = msg_id

            except Exception as e:
                logger.error(f"Cowrie bridge error: {e}")
                await asyncio.sleep(2)

    async def _process_event(self, msg_id: str, msg_data: dict):
        try:
            event = dict(msg_data)
            honeypot = event.get("honeypot", "")
            event_type = event.get("event_type", "")

            # Cowrie uses "cowrie.*" event types; also check honeypot=ssh
            is_cowrie = honeypot == "ssh" or event_type.startswith("cowrie.")
            if not is_cowrie:
                return

            src_ip = event.get("src_ip", "")
            if not src_ip or src_ip == "0.0.0.0":
                return

            src_port = 0
            try:
                src_port = int(event.get("src_port", 0))
            except (ValueError, TypeError):
                pass

            # Build or reuse session per IP+port combo
            session_key = f"{src_ip}:{src_port}"
            if session_key not in self._sessions:
                session_id = _make_session_id(src_ip, src_port)
                self._sessions[session_key] = {
                    "session_id": session_id,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "seq": 0,
                    "start_time": datetime.utcnow(),
                    "actions": [],
                    "commands": [],
                    "credentials": [],
                    "files": [],
                }

            session = self._sessions[session_key]
            session["seq"] += 1
            seq = session["seq"]

            action_type = COWRIE_EVENT_MAP.get(event_type, event_type.replace("cowrie.", ""))

            # Parse data field for enriched details
            data = event.get("data", {})
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except (json.JSONDecodeError, TypeError):
                    data = {}

            username = data.get("username", event.get("username", ""))
            password = data.get("password", event.get("password", ""))
            command = data.get("command", data.get("input", data.get("message", "")))
            filename = data.get("filename", data.get("url", ""))
            fingerprint = data.get("fingerprint", "")
            version = data.get("version", "")

            # Track credentials
            if action_type in ("login_success", "login_failure"):
                cred = {
                    "username": username,
                    "password": password,
                    "success": action_type == "login_success",
                    "timestamp": datetime.utcnow().isoformat(),
                }
                session["credentials"].append(cred)

            # Track commands
            if action_type == "command" and command:
                session["commands"].append(command)

            # Track file transfers
            if action_type in ("file_download", "file_upload") and filename:
                session["files"].append({
                    "filename": filename,
                    "type": action_type,
                    "timestamp": datetime.utcnow().isoformat(),
                })

            # Build the session event
            raw = command or username or filename or event_type
            session_event = {
                "session_id": session["session_id"],
                "honeypot": "ssh",
                "src_ip": src_ip,
                "src_port": src_port,
                "action_seq": seq,
                "action_type": action_type,
                "data": json.dumps(data),
                "raw": raw,
                "direction": "inbound",
                "timestamp": datetime.utcnow().isoformat(),
            }

            # Serialize for Redis
            stream_event = {}
            for k, v in session_event.items():
                if isinstance(v, (dict, list)):
                    stream_event[k] = json.dumps(v)
                elif v is None:
                    stream_event[k] = ""
                else:
                    stream_event[k] = str(v)

            stream_key = f"honeypot:session:ssh:{session['session_id']}"
            await self._redis.xadd(stream_key, stream_event, maxlen=10000)

            # Also collect metadata for the main events stream (one per sess)
            if seq == 1:
                meta_event = {
                    "timestamp": datetime.utcnow().isoformat(),
                    "honeypot": "ssh",
                    "event_type": "session_start",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "data": json.dumps({
                        "session_id": session["session_id"],
                        "fingerprint": fingerprint,
                        "version": version,
                        "username": username,
                    }),
                    "raw": f"SSH session {session['session_id'][:12]}",
                }
                await self._redis.xadd(
                    "honeypot:events",
                    {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in meta_event.items()},
                    maxlen=100000,
                )

        except Exception as e:
            logger.warning(f"Cowrie bridge process error: {e}")

    async def close(self):
        if self._redis:
            await self._redis.aclose()
