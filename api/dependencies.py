"""FastAPI dependencies — DB, Redis, ML singletons."""

import asyncio
import json
import os
import logging
from typing import Optional, Any, Callable, Awaitable

import asyncpg
import redis.asyncio as aioredis
from fastapi import Request

from ml.classifier import MLClassifier
from pipeline.models import init_db
from intelligence.engine import IntelligenceEngine

logger = logging.getLogger("api.dependencies")

PG_DSN = os.environ.get(
    "PG_DSN_ASYNC",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))


class AppDependencies:
    def __init__(self):
        self.pg: Optional[asyncpg.Pool] = None
        self.redis: Optional[aioredis.Redis] = None
        self.ml: Optional[MLClassifier] = None
        self.intelligence: Optional[IntelligenceEngine] = None

    async def _run_migrations(self):
        import subprocess
        import sys

        for attempt in range(5):
            try:
                result = subprocess.run(
                    [sys.executable, "-m", "scripts.run_migrations"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if result.returncode == 0:
                    logger.info("Database schema is up to date")
                    return
                if "No module named 'alembic'" in result.stderr:
                    logger.warning("alembic not available, falling back to create_all")
                    break
                if "DuplicateTable" in result.stderr:
                    logger.info("Tables already exist — stamping and continuing")
                    self._stamp_alembic()
                    return
                logger.warning(
                    f"Migration attempt {attempt + 1} failed: {result.stderr[:200]}"
                )
            except subprocess.TimeoutExpired:
                logger.warning(f"Migration attempt {attempt + 1} timed out")
            except Exception as e:
                logger.warning(f"Migration attempt {attempt + 1} error: {e}")
            if attempt < 4:
                await asyncio.sleep(2**attempt)
        logger.info("Falling back to create_all")
        await self._create_all_fallback()

    def _stamp_alembic(self):
        try:
            from alembic.config import Config
            from alembic.command import stamp

            cfg = Config("/app/alembic.ini")
            cfg.set_main_option(
                "sqlalchemy.url",
                PG_DSN.replace("postgresql://", "postgresql+asyncpg://"),
            )
            stamp(cfg, "0001")
        except Exception:
            pass

    async def _create_all_fallback(self):
        async_dsn = PG_DSN.replace("postgresql://", "postgresql+asyncpg://")
        for attempt in range(5):
            try:
                await init_db(async_dsn)
                logger.info("Database schema initialized (create_all fallback)")
                break
            except Exception as e:
                if attempt < 4:
                    wait = 2**attempt
                    logger.warning(
                        f"Schema init attempt {attempt + 1} failed, retrying in {wait}s: {e}"
                    )
                    await asyncio.sleep(wait)
                else:
                    logger.warning(
                        f"Schema initialization failed (may already exist): {e}"
                    )

    async def initialize(self):
        await self._run_migrations()

        for attempt in range(5):
            try:
                self.pg = await asyncpg.create_pool(PG_DSN, min_size=5, max_size=20)
                logger.info("Connected to PostgreSQL")
                break
            except Exception as e:
                if attempt < 4:
                    wait = 2**attempt
                    logger.warning(
                        f"PostgreSQL connection attempt {attempt + 1} failed, retrying in {wait}s: {e}"
                    )
                    await asyncio.sleep(wait)
                else:
                    logger.error(f"PostgreSQL connection failed after 5 attempts: {e}")

        try:
            self.redis = aioredis.Redis(
                host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
            )
            await self.redis.ping()
            logger.info("Connected to Redis")
        except Exception as e:
            logger.error(f"Redis connection failed: {e}")

        try:
            self.ml = MLClassifier()
            self.ml.load_models()
            if self.ml._loaded:
                logger.info("ML models loaded")
        except Exception as e:
            logger.error(f"ML model loading failed: {e}")

        try:
            self.intelligence = IntelligenceEngine()
            await self.intelligence.initialize()
            logger.info("Intelligence engine initialised")
        except Exception as e:
            logger.error(f"Intelligence engine initialization failed: {e}")

    async def close(self):
        if self.pg:
            await self.pg.close()
        if self.redis:
            await self.redis.aclose()
        if self.intelligence:
            await self.intelligence.shutdown()


deps = AppDependencies()


async def get_pg() -> Optional[asyncpg.Pool]:
    return deps.pg


async def get_redis() -> Optional[aioredis.Redis]:
    return deps.redis


async def get_ml() -> Optional[MLClassifier]:
    return deps.ml


async def get_intelligence() -> Optional[IntelligenceEngine]:
    return deps.intelligence


async def get_db_connection(request: Request):
    if deps.pg:
        async with deps.pg.acquire() as conn:
            yield conn
    else:
        yield None


async def cache_or_fetch(
    redis: Optional[aioredis.Redis],
    key: str,
    ttl: int,
    fetch_fn: Callable[[], Awaitable[Any]],
) -> Any:
    if redis:
        cached = await redis.get(key)
        if cached:
            return json.loads(cached)
    result = await fetch_fn()
    if redis:
        await redis.setex(key, ttl, json.dumps(result, default=str))
    return result
