"""Event emitter for FTP honeypot — publishes to Redis stream and session stream."""

import os
import json
import asyncio
import logging
import threading
from datetime import datetime, timezone
from typing import Optional

import redis.asyncio as aioredis

from session_helper import SessionEmitter, ActionType, Direction

logger = logging.getLogger("ftp.emitter")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))


class _BackgroundLoop:
    """One event loop in a daemon thread, shared by every FTP session.

    pyftpdlib runs a single-threaded IO loop, so Redis I/O must never happen on
    it: a slow Redis would freeze every FTP client. Events are handed to this
    loop and the FTP handler carries on immediately. Coroutines start in the
    order they are submitted, so each session's action_seq stays in order.
    """

    _loop: Optional[asyncio.AbstractEventLoop] = None
    _lock = threading.Lock()

    @classmethod
    def submit(cls, coro):
        with cls._lock:
            if cls._loop is None:
                cls._loop = asyncio.new_event_loop()
                threading.Thread(target=cls._loop.run_forever, name="ftp-events", daemon=True).start()
        future = asyncio.run_coroutine_threadsafe(coro, cls._loop)
        future.add_done_callback(_log_failure)
        return future


def _log_failure(future):
    exc = future.exception()
    if exc is not None:
        logger.warning("FTP event emit failed: %s", exc)


async def _after(previous, coro):
    if previous is not None:
        try:
            await asyncio.wrap_future(previous)
        except Exception:
            pass  # already logged by _log_failure
    return await coro


_redis: Optional[aioredis.Redis] = None


def _shared_redis() -> aioredis.Redis:
    """Created and used only on the background loop."""
    global _redis
    if _redis is None:
        _redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                                socket_timeout=2, socket_connect_timeout=2)
    return _redis


class FTPEventEmitter:
    """Emits normalized events to Redis streams for the pipeline (non-blocking)."""

    def __init__(self, session_emitter: SessionEmitter):
        self._session = session_emitter
        self._closed = False
        self._last = None  # this session's previous event, still in flight

    def _submit(self, coro):
        if self._closed:
            coro.close()
            return
        # Chain each event after the previous one, so a session's events are
        # written in order and close() never cuts off the final write.
        self._last = _BackgroundLoop.submit(_after(self._last, coro))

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
        self._submit(self._publish(event))

    @staticmethod
    async def _publish(event: dict):
        stream_event = {
            k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
            for k, v in event.items()
        }
        await _shared_redis().xadd("honeypot:events", stream_event, maxlen=100000, approximate=True)

    def emit_action(self, action_type: ActionType, data: dict, raw: str = "",
                    direction: Direction = Direction.INBOUND):
        self._submit(self._session.emit(action_type, data, raw, direction))

    def emit_connection(self, **extra):
        self._submit(self._session.emit_connection(**extra))

    def emit_disconnection(self, reason: str = "", **extra_data):
        self._submit(self._session.emit_disconnection(reason, **extra_data))

    def emit_login(self, username: str, password: str, success: bool):
        self._submit(self._session.emit_login(username, password, success))

    def emit_command(self, command: str, **extra):
        self._submit(self._session.emit(ActionType.COMMAND, {"command": command, **extra}, command))

    def emit_file_download(self, filename: str, size: int = 0, **extra):
        self._submit(self._session.emit_file_download(filename, size, **extra))

    def emit_file_upload(self, filename: str, size: int = 0, **extra):
        self._submit(self._session.emit_file_upload(filename, size, **extra))

    def emit_bruteforce(self, username: str, attempts: int = 1, **extra):
        self._submit(self._session.emit_bruteforce(username, attempts, **extra))

    def emit_enumeration(self, enum_type: str, detail: str = "", **extra):
        self._submit(self._session.emit_enumeration(enum_type, detail, **extra))

    def close(self):
        """Call once, after the last event of the session."""
        if not self._closed:
            self._submit(self._session.close())
            self._closed = True
