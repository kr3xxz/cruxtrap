"""SessionCleanup — garbage collector for expired session Redis streams and stale DB records.

Runs periodically to:
1. Find `honeypot:session:*` Redis streams older than SESSION_STREAM_TTL
2. Delete expired streams from Redis
3. Mark stale session_replays in PostgreSQL (no updates for >24h) as expired
"""
import os
import json
import logging
import asyncio
from typing import Optional
from datetime import datetime, timedelta

import redis.asyncio as aioredis
import asyncpg

logger = logging.getLogger("pipeline.session_cleanup")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

SESSION_STREAM_TTL = timedelta(hours=24)
SESSION_DB_TTL = timedelta(hours=48)
CLEANUP_INTERVAL = 3600  # 1 hour


class SessionCleanup:
    """Periodic garbage collection for stale session data."""

    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Pool] = None

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
        )
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=1, max_size=2)

    async def run_forever(self):
        await self.connect()
        logger.info(f"Session cleanup started (interval={CLEANUP_INTERVAL}s)")

        while True:
            try:
                await self._cleanup_streams()
                await self._cleanup_db()
            except Exception as e:
                logger.error(f"Session cleanup error: {e}")

            await asyncio.sleep(CLEANUP_INTERVAL)

    async def _cleanup_streams(self):
        """Delete Redis session streams older than SESSION_STREAM_TTL."""
        if not self._redis:
            return

        try:
            keys = await self._redis.keys("honeypot:session:*")
            if not keys:
                return

            now = datetime.utcnow()
            deleted = 0

            for key in keys:
                try:
                    # Use MEMORY USAGE or XINFO to check stream age
                    # XINFO STREAM gives first-entry timestamp
                    info = await self._redis.execute_command("XINFO", "STREAM", key)
                    if not info:
                        continue

                    # info is a flat list: [key, val, key, val, ...]
                    info_dict = {info[i]: info[i+1] for i in range(0, len(info), 2)}

                    # first-entry time in milliseconds
                    first_entry_ms = info_dict.get("first-entry")
                    if not first_entry_ms or len(first_entry_ms) < 1:
                        continue

                    # first-entry[0] is the Redis message ID: "timestamp-seq"
                    first_id = first_entry_ms[0]
                    entry_timestamp_ms = int(first_id.split("-")[0])

                    # Convert Redis timestamp (ms) to datetime
                    entry_time = datetime.fromtimestamp(entry_timestamp_ms / 1000.0)
                    age = now - entry_time

                    if age > SESSION_STREAM_TTL:
                        await self._redis.delete(key)
                        deleted += 1
                        logger.info(f"Deleted stale session stream: {key} (age={age})")
                except Exception as e:
                    logger.debug(f"Failed to check stream {key}: {e}")

            if deleted:
                logger.info(f"Session cleanup: deleted {deleted} stale Redis streams")
        except Exception as e:
            logger.warning(f"Redis stream cleanup failed: {e}")

    async def _cleanup_db(self):
        """Mark stale session_replays that haven't been updated in SESSION_DB_TTL."""
        if not self._pg:
            return

        try:
            cutoff = datetime.utcnow() - SESSION_DB_TTL
            async with self._pg.acquire() as conn:
                result = await conn.execute(
                    """UPDATE session_replays
                       SET tags = CASE
                           WHEN tags IS NULL OR tags = '[]'::jsonb THEN '["expired"]'::jsonb
                           ELSE tags || '["expired"]'::jsonb
                       END
                       WHERE updated_at < $1
                       AND NOT (tags::jsonb @> '["expired"]'::jsonb)""",
                    cutoff,
                )
                # result is "UPDATE N" string
                parts = result.split()
                if len(parts) == 2 and int(parts[1]) > 0:
                    logger.info(f"Session cleanup: marked {parts[1]} stale DB sessions as expired")
        except Exception as e:
            logger.warning(f"DB cleanup failed: {e}")

    async def close(self):
        if self._redis:
            await self._redis.aclose()
        if self._pg:
            await self._pg.close()
