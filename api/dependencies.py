"""FastAPI dependencies — DB, Redis, ML singletons."""
import os
import logging
from typing import Optional

import asyncpg
import redis.asyncio as aioredis
from fastapi import Request

from ml.classifier import MLClassifier
from pipeline.models import init_db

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

    async def initialize(self):
        async_dsn = PG_DSN.replace("postgresql://", "postgresql+asyncpg://")
        try:
            await init_db(async_dsn)
            logger.info("Database schema initialized")
        except Exception as e:
            logger.warning(f"Schema initialization failed (may already exist): {e}")

        try:
            self.pg = await asyncpg.create_pool(PG_DSN, min_size=5, max_size=20)
            logger.info("Connected to PostgreSQL")
        except Exception as e:
            logger.error(f"PostgreSQL connection failed: {e}")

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

    async def close(self):
        if self.pg:
            await self.pg.close()
        if self.redis:
            await self.redis.aclose()


deps = AppDependencies()


async def get_pg() -> Optional[asyncpg.Pool]:
    return deps.pg


async def get_redis() -> Optional[aioredis.Redis]:
    return deps.redis


async def get_ml() -> Optional[MLClassifier]:
    return deps.ml


async def get_db_connection(request: Request):
    if deps.pg:
        async with deps.pg.acquire() as conn:
            yield conn
    else:
        yield None
