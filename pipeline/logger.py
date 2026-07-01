"""Redis Stream producer — standardized event format for honeypots."""
import json
import logging
from datetime import datetime
from typing import Optional, Dict, Any

import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.logger")

STANDARD_FIELDS = {
    "timestamp",
    "honeypot",
    "event_type",
    "src_ip",
    "src_port",
    "data",
    "raw",
}


def validate_event(event: dict) -> bool:
    required = {"timestamp", "honeypot", "event_type", "src_ip"}
    missing = required - set(event.keys())
    if missing:
        logger.warning(f"Event missing required fields: {missing}")
        return False
    return True


class RedisEventLogger:
    def __init__(self, host: str = "redis", port: int = 6379, stream: str = "honeypot:events"):
        self.host = host
        self.port = port
        self.stream = stream
        self._redis: Optional[aioredis.Redis] = None

    async def connect(self):
        self._redis = aioredis.Redis(
            host=self.host,
            port=self.port,
            decode_responses=True,
            socket_connect_timeout=5,
            retry_on_timeout=True,
            health_check_interval=30,
        )
        await self._redis.ping()
        logger.info(f"Connected to Redis at {self.host}:{self.port}")

    async def publish(self, event: dict) -> Optional[str]:
        if not validate_event(event):
            return None

        try:
            if self._redis is None:
                await self.connect()

            # Ensure all values are strings for Redis Streams
            stream_event = {}
            for k, v in event.items():
                if isinstance(v, (dict, list)):
                    stream_event[k] = json.dumps(v, default=str)
                elif isinstance(v, datetime):
                    stream_event[k] = v.isoformat()
                elif v is None:
                    stream_event[k] = ""
                else:
                    stream_event[k] = str(v)

            msg_id = await self._redis.xadd(self.stream, stream_event, maxlen=100000)
            return msg_id
        except Exception as e:
            logger.error(f"Failed to publish event: {e}")
            return None

    async def close(self):
        if self._redis:
            await self._redis.aclose()
            self._redis = None

    async def get_stream_length(self) -> int:
        if not self._redis:
            return 0
        try:
            return await self._redis.xlen(self.stream)
        except Exception as e:
            logger.error(f"Failed to get stream length: {e}")
            return 0
