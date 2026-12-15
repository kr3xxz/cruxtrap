"""Centralized connection management for Redis and PostgreSQL with auto-reconnect.

All pipeline components should use this module instead of creating their own
connections. Provides:
  - Retry with exponential backoff
  - Auto-reconnect on connection loss
  - Connection pooling for PostgreSQL
  - Health checking
  - Graceful shutdown
"""

from __future__ import annotations

import os
import asyncio
import logging

import asyncpg
import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.connection_manager")

# Passed as keyword arguments rather than a DSN string, so passwords containing
# URL characters (@ / # ? :) work. PG_DSN, if set, still takes precedence.
PG_DSN = os.environ.get("PG_DSN")
PG_PARAMS = {
    "user": os.environ.get("POSTGRES_USER", "cruxtrap"),
    "password": os.environ.get("POSTGRES_PASSWORD", "changeme"),
    "host": os.environ.get("POSTGRES_HOST", "postgres"),
    "port": int(os.environ.get("POSTGRES_PORT", "5432")),
    "database": os.environ.get("POSTGRES_DB", "cruxtrap"),
}
PG_TARGET = f"{PG_PARAMS['host']}:{PG_PARAMS['port']}/{PG_PARAMS['database']}"  # for logs: no password

# Errors that mean "the connection is gone", as opposed to "this event is bad".
CONNECTION_ERRORS = (
    ConnectionError, OSError, asyncio.TimeoutError,
    asyncpg.exceptions.PostgresConnectionError, asyncpg.exceptions.InterfaceError,
    asyncpg.exceptions.CannotConnectNowError, asyncpg.exceptions.AdminShutdownError,
)
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

_REDIS_RECONNECT_DELAYS = [1, 2, 4, 8, 16, 30]
_PG_RECONNECT_DELAYS = [1, 2, 4, 8, 16, 30]


class ConnectionManager:
    """Manages Redis and PostgreSQL connections with auto-reconnect."""

    def __init__(self):
        self._redis: aioredis.Redis | None = None
        self._pg_pool: asyncpg.Pool | None = None
        self._pg_connection: asyncpg.Connection | None = None
        self._closed = False

    # ── Redis ──────────────────────────────────────────────────────────

    async def get_redis(self) -> aioredis.Redis:
        if self._redis is None:
            self._redis = await self._create_redis()
        try:
            await self._redis.ping()
        except (ConnectionError, OSError, asyncio.TimeoutError):
            logger.warning("Redis ping failed, reconnecting...")
            await self._reconnect_redis()
        return self._redis

    async def _create_redis(self) -> aioredis.Redis:
        for delay in _REDIS_RECONNECT_DELAYS:
            try:
                r = aioredis.Redis(
                    host=REDIS_HOST,
                    port=REDIS_PORT,
                    decode_responses=True,
                    socket_connect_timeout=5,
                    socket_keepalive=True,
                    retry_on_timeout=True,
                )
                await r.ping()
                logger.info("Connected to Redis", extra={"host": REDIS_HOST, "port": REDIS_PORT})
                return r
            except (ConnectionError, OSError, asyncio.TimeoutError) as e:
                logger.warning("Redis connection failed, retrying in %ss: %s", delay, e)
                await asyncio.sleep(delay)
        logger.error("Redis connection failed after all retries")
        raise ConnectionError(f"Cannot connect to Redis at {REDIS_HOST}:{REDIS_PORT}")

    async def _reconnect_redis(self):
        try:
            if self._redis:
                await self._redis.aclose()
        except Exception:
            pass
        self._redis = await self._create_redis()

    # ── PostgreSQL ─────────────────────────────────────────────────────────

    async def get_pg_pool(self, min_size: int = 2, max_size: int = 10) -> asyncpg.Pool:
        if self._pg_pool is None:
            self._pg_pool = await self._create_pg_pool(min_size, max_size)
        return self._pg_pool

    async def get_pg_connection(self) -> asyncpg.Connection:
        if self._pg_connection is None:
            self._pg_connection = await self._create_pg_connection()
        try:
            await self._pg_connection.execute("SELECT 1")
        except (*CONNECTION_ERRORS, asyncpg.exceptions.PostgresError):
            logger.warning("PostgreSQL connection lost, reconnecting...")
            await self._reconnect_pg()
        return self._pg_connection

    async def _create_pg_pool(self, min_size: int, max_size: int) -> asyncpg.Pool:
        for delay in _PG_RECONNECT_DELAYS:
            try:
                pool = await asyncpg.create_pool(
                    PG_DSN,
                    **({} if PG_DSN else PG_PARAMS),
                    min_size=min_size,
                    max_size=max_size,
                    command_timeout=30,
                    timeout=10,
                )
                logger.info("Connected to PostgreSQL pool")
                return pool
            except CONNECTION_ERRORS as e:
                logger.warning("PostgreSQL pool connection failed, retrying in %ss: %s", delay, e)
                await asyncio.sleep(delay)
        raise ConnectionError(f"Cannot connect to PostgreSQL at {PG_TARGET}")

    async def _create_pg_connection(self) -> asyncpg.Connection:
        for delay in _PG_RECONNECT_DELAYS:
            try:
                conn = await asyncpg.connect(PG_DSN, **({} if PG_DSN else PG_PARAMS), timeout=10)
                logger.info("Connected to PostgreSQL at %s", PG_TARGET)
                return conn
            except CONNECTION_ERRORS as e:
                logger.warning("PostgreSQL connection failed, retrying in %ss: %s", delay, e)
                await asyncio.sleep(delay)
        raise ConnectionError(f"Cannot connect to PostgreSQL at {PG_TARGET}")

    async def _reconnect_pg(self):
        try:
            if self._pg_connection:
                await self._pg_connection.close()
        except Exception:
            pass
        self._pg_connection = await self._create_pg_connection()

    async def reset(self):
        """Drop the PostgreSQL connection so the next get_pg_connection() makes a new one."""
        conn, self._pg_connection = self._pg_connection, None
        if conn is not None:
            try:
                await asyncio.wait_for(conn.close(), timeout=5)
            except Exception:
                conn.terminate()

    # ── Shutdown ───────────────────────────────────────────────────────────

    async def close(self):
        self._closed = True
        if self._redis:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None
        if self._pg_pool:
            try:
                await self._pg_pool.close()
            except Exception:
                pass
            self._pg_pool = None
        if self._pg_connection:
            try:
                await self._pg_connection.close()
            except Exception:
                pass
            self._pg_connection = None
        logger.info("Connection manager closed")


# Module-level singleton
_connection_manager: ConnectionManager | None = None


def get_connection_manager() -> ConnectionManager:
    global _connection_manager
    if _connection_manager is None:
        _connection_manager = ConnectionManager()
    return _connection_manager
