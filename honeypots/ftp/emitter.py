"""Event emitter for FTP honeypot — publishes to Redis stream and session stream."""

import os
import json
import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

import redis.asyncio as aioredis

from session_helper import SessionEmitter, ActionType, Direction

logger = logging.getLogger("ftp.emitter")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))


class FTPEventEmitter:
    """Emits normalized events to Redis streams for the pipeline."""

    def __init__(self, session_emitter: SessionEmitter):
        self._session = session_emitter
        self._redis: Optional[aioredis.Redis] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def _ensure_loop(self):
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)

    async def _ensure_redis(self):
        if self._redis is not None:
            try:
                await self._redis.ping()
                return
            except Exception:
                self._redis = None
        self._redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True,
        )

    def _run_async(self, coro):
        self._ensure_loop()
        try:
            return self._loop.run_until_complete(coro)
        except Exception as e:
            logger.warning("Async operation failed: %s", e)
            return None

    def publish_event(self, event_type: str, data: dict, raw: str = "",
                      direction: str = "inbound"):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "honeypot": "ftp",
            "protocol": "ftp",
            "event_type": event_type,
            "src_ip": self._session.src_ip,
            "src_port": self._session.src_port or 0,
            "direction": direction,
            "data": data,
            "raw": raw or event_type,
        }
        self._run_async(self._publish(event))

    async def _publish(self, event: dict):
        await self._ensure_redis()
        try:
            stream_event = {
                k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                for k, v in event.items()
            }
            await self._redis.xadd(
                "honeypot:events",
                stream_event,
                maxlen=100000,
            )
        except Exception as e:
            logger.error("Redis publish failed: %s", e)

    def emit_action(self, action_type: ActionType, data: dict, raw: str = "",
                    direction: Direction = Direction.INBOUND):
        try:
            self._run_async(self._session.emit(action_type, data, raw, direction))
        except Exception as e:
            logger.warning("Session emit failed: %s", e)

    def emit_connection(self, **extra):
        try:
            self._run_async(self._session.emit_connection(**extra))
        except Exception as e:
            logger.warning("Connection emit failed: %s", e)

    def emit_disconnection(self, reason: str = "", **extra_data):
        try:
            self._run_async(self._session.emit_disconnection(reason, **extra_data))
        except Exception as e:
            logger.warning("Disconnect emit failed: %s", e)

    def emit_login(self, username: str, password: str, success: bool):
        try:
            self._run_async(self._session.emit_login(username, password, success))
        except Exception as e:
            logger.warning("Login emit failed: %s", e)

    def emit_command(self, command: str, **extra):
        try:
            self._run_async(
                self._session.emit(ActionType.COMMAND, {"command": command, **extra}, command)
            )
        except Exception as e:
            logger.warning("Command emit failed: %s", e)

    def emit_file_download(self, filename: str, size: int = 0, **extra):
        try:
            self._run_async(self._session.emit_file_download(filename, size, **extra))
        except Exception as e:
            logger.warning("File download emit failed: %s", e)

    def emit_file_upload(self, filename: str, size: int = 0, **extra):
        try:
            self._run_async(self._session.emit_file_upload(filename, size, **extra))
        except Exception as e:
            logger.warning("File upload emit failed: %s", e)

    def emit_bruteforce(self, username: str, attempts: int = 1, **extra):
        try:
            self._run_async(self._session.emit_bruteforce(username, attempts, **extra))
        except Exception as e:
            logger.warning("Bruteforce emit failed: %s", e)

    def emit_enumeration(self, enum_type: str, detail: str = "", **extra):
        try:
            self._run_async(self._session.emit_enumeration(enum_type, detail, **extra))
        except Exception as e:
            logger.warning("Enumeration emit failed: %s", e)

    def close(self):
        if self._loop and not self._loop.is_closed():
            try:
                if self._redis:
                    self._run_async(self._redis.aclose())
                self._run_async(self._session.close())
            except Exception:
                pass
            self._loop.close()
        self._loop = None
        self._redis = None
