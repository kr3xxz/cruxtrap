"""Cross-IP correlation using payload hashing — detects coordinated attacks.

Hashes payload (command, query, request body) content and groups events
from different IPs that share the same payload hash, revealing botnets,
coordinated scans, and shared exploit kits.
"""
import os
import json
import hashlib
import logging
import asyncio
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Optional

import redis.asyncio as aioredis
import asyncpg

logger = logging.getLogger("pipeline.cross_ip")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

CORRELATION_WINDOW = timedelta(hours=24)
MIN_CORRELATION_IPS = 3
CLEANUP_INTERVAL = 300


def hash_payload(payload: str) -> str:
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def extract_payload(event: dict) -> str:
    data = event.get("data", {})
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            pass
    if isinstance(data, dict):
        for key in ("command", "query", "body", "payload", "raw", "path"):
            val = data.get(key)
            if val and isinstance(val, str) and len(val) > 5:
                return val
    raw = event.get("raw", "")
    if raw and len(raw) > 5:
        return raw
    return event.get("event_type", "unknown")


class CrossIPCorrelator:
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Pool] = None
        self._payload_map: dict[str, set[str]] = defaultdict(set)
        self._payload_events: dict[str, list[dict]] = defaultdict(list)
        self._last_cleanup = datetime.utcnow()

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
        )
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)

    async def process_stream(self):
        await self.connect()
        logger.info("Cross-IP correlator listening...")
        last_id = "0-0"

        while True:
            try:
                results = await self._redis.xread(
                    {"honeypot:events:enriched": last_id}, count=50, block=3000
                )
                if results:
                    for _, messages in results:
                        for msg_id, msg_data in messages:
                            await self._correlate(dict(msg_data))
                        last_id = msg_id

                if (datetime.utcnow() - self._last_cleanup).total_seconds() > CLEANUP_INTERVAL:
                    self._cleanup()
                    self._last_cleanup = datetime.utcnow()

            except Exception as e:
                logger.error(f"Cross-IP correlator error: {e}")
                await asyncio.sleep(2)

    async def _correlate(self, event: dict):
        ip = event.get("src_ip", "")
        if not ip:
            return

        payload = extract_payload(event)
        phash = hash_payload(payload)

        self._payload_map[phash].add(ip)
        self._payload_events[phash].append({
            "ip": ip,
            "timestamp": datetime.utcnow().isoformat(),
            "honeypot": event.get("honeypot", ""),
            "event_type": event.get("event_type", ""),
            "phash": phash,
        })

        ip_count = len(self._payload_map[phash])
        if ip_count >= MIN_CORRELATION_IPS and ip_count < MIN_CORRELATION_IPS + 5:
            await self._emit_correlation(phash, ip_count)

    async def _emit_correlation(self, phash: str, ip_count: int):
        ips = list(self._payload_map[phash])
        events = self._payload_events[phash][-10:]

        now = datetime.utcnow()
        def _parse_dt(s):
            try:
                ts = datetime.fromisoformat(s) if isinstance(s, str) else s
                return ts.replace(tzinfo=None) if isinstance(ts, datetime) and ts.tzinfo is not None else ts
            except (ValueError, TypeError):
                return now
        correlation = {
            "phash": phash,
            "ip_count": ip_count,
            "unique_ips": ips,
            "sample_events": events,
            "first_seen": _parse_dt(events[0]["timestamp"]) if events else now,
            "last_seen": _parse_dt(events[-1]["timestamp"]) if events else now,
            "detected_at": now,
        }

        logger.info(f"Cross-IP correlation: {phash} shared by {ip_count} IPs: {', '.join(ips[:5])}...")

        await self._redis.xadd(
            "honeypot:correlations",
            {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in correlation.items()},
            maxlen=10000,
        )

        if self._pg:
            async with self._pg.acquire() as conn:
                try:
                    await conn.execute(
                        """INSERT INTO cross_ip_correlations
                           (phash, ip_count, unique_ips, sample_events,
                            first_seen, last_seen, detected_at)
                           VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6, $7)
                           ON CONFLICT (phash) DO UPDATE SET
                           ip_count = EXCLUDED.ip_count,
                           unique_ips = EXCLUDED.unique_ips,
                           sample_events = EXCLUDED.sample_events,
                           last_seen = EXCLUDED.last_seen""",
                        phash, ip_count,
                        json.dumps(ips), json.dumps(events),
                        correlation["first_seen"], correlation["last_seen"],
                        correlation["detected_at"],
                    )
                except Exception as e:
                    logger.error(f"DB store correlation failed: {e}")

    def _cleanup(self):
        cutoff = datetime.utcnow() - CORRELATION_WINDOW
        for phash in list(self._payload_events.keys()):
            self._payload_events[phash] = [
                e for e in self._payload_events[phash]
                if e["timestamp"] >= cutoff.isoformat()
            ]
            if not self._payload_events[phash]:
                del self._payload_events[phash]
                if phash in self._payload_map:
                    del self._payload_map[phash]
