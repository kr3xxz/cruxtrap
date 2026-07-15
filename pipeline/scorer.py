"""Attacker reputation scoring pipeline — writes to attacker_profiles."""

import os
import json
import asyncio
import logging
from datetime import datetime, timezone

import asyncpg
import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.scorer")

PG_DSN = os.environ.get(
    "PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap"
)
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

SEVERITY_WEIGHTS = {"info": 1, "low": 5, "medium": 15, "high": 40, "critical": 100}
MAX_SCORE = 100
DECAY_PER_DAY = 0.95


class AttackerScorer:
    def __init__(self):
        self.pg_pool = None
        self.redis = None

    async def connect(self):
        self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        self.redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
        )

    async def process_stream(self):
        await self.connect()
        logger.info("Attacker scorer listening for enriched events...")
        last_id = "0-0"

        while True:
            try:
                results = await self.redis.xread(
                    {"honeypot:events:enriched": last_id}, count=10, block=3000
                )
                if results:
                    for stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            await self._score_event(dict(msg_data))
                        last_id = msg_id
            except Exception as e:
                logger.error(f"Scorer error: {e}")
                await asyncio.sleep(3)

    async def _score_event(self, event: dict):
        deserialized = {}
        for k, v in event.items():
            try:
                deserialized[k] = json.loads(v)
            except (json.JSONDecodeError, TypeError):
                deserialized[k] = v
        event = deserialized
        ip = event.get("src_ip", "")
        if not ip:
            return

        severity = str(event.get("severity", "info"))
        attack_type = str(event.get("attack_type", "unknown"))
        is_anomaly = event.get("is_anomaly", False)
        anomaly_score = float(event.get("anomaly_score", 0))

        def _to_bool(v) -> bool:
            if isinstance(v, bool):
                return v
            if isinstance(v, str):
                return v.lower() in ("true", "1", "yes")
            return bool(v)

        is_tor = _to_bool(event.get("is_tor", False))
        is_proxy = _to_bool(event.get("is_proxy", False))
        is_scanner = _to_bool(event.get("is_scanner", False))
        campaign_id = event.get("campaign_id")

        base_score = SEVERITY_WEIGHTS.get(severity, 1)

        if is_anomaly:
            base_score = int(base_score * (1 + anomaly_score))
        if is_tor:
            base_score = int(base_score * 1.5)
        if is_proxy:
            base_score = int(base_score * 1.3)
        if campaign_id:
            base_score = int(base_score * 1.2)

        async with self.pg_pool.acquire() as conn:
            existing = await conn.fetchrow(
                "SELECT * FROM attacker_profiles WHERE ip = $1", ip
            )

            if existing:
                old_score = float(existing["reputation_score"] or 0)
                days_active = float(existing["days_active"] or 0)
                decay = DECAY_PER_DAY**days_active if days_active > 0 else 1.0
                decayed_score = old_score * decay

                new_score = min(decayed_score + base_score, MAX_SCORE)
                total_events = int(existing["total_events"]) + 1
                unique_types = existing["unique_attack_types"]
                campaign_count = int(existing["campaign_participation"])
                if campaign_id:
                    campaign_count += 1

                history = (
                    json.loads(existing["score_history"])
                    if existing["score_history"]
                    else []
                )
                history.append(
                    {
                        "score": new_score,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": attack_type,
                        "delta": base_score,
                    }
                )
                history = history[-100:]

                level = self._calculate_level(new_score)

                await conn.execute(
                    """UPDATE attacker_profiles SET
                       reputation_score = $1, reputation_level = $2,
                       total_events = $3, campaign_participation = $4,
                       is_tor = $5, is_proxy = $6, is_scanner = $7,
                       unique_attack_types = $8, last_seen = NOW(),
                       score_history = $9, severity_multiplier = $10,
                       days_active = $11
                       WHERE ip = $12""",
                    new_score,
                    level,
                    total_events,
                    campaign_count,
                    is_tor or existing["is_tor"],
                    is_proxy or existing["is_proxy"],
                    is_scanner or existing["is_scanner"],
                    max(
                        unique_types,
                        len(
                            set(
                                json.loads(existing.get("techniques_used", "[]"))
                                if isinstance(existing.get("techniques_used"), str)
                                else existing.get("techniques_used", [])
                                + [attack_type]
                            )
                        ),
                    ),
                    json.dumps(history),
                    new_score / 100,
                    days_active,
                    ip,
                )
            else:
                new_score = min(base_score, MAX_SCORE)
                level = self._calculate_level(new_score)
                history = json.dumps(
                    [
                        {
                            "score": new_score,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "event_type": attack_type,
                            "delta": base_score,
                        }
                    ]
                )

                await conn.execute(
                    """INSERT INTO attacker_profiles
                       (ip, first_seen, last_seen, total_events, unique_attack_types,
                        campaign_participation, is_tor, is_proxy, is_scanner,
                        days_active, severity_multiplier, reputation_score,
                        reputation_level, score_history,
                        unique_honeypots, countries, tools_detected,
                        techniques_used, tags, sessions)
                       VALUES ($1, NOW(), NOW(), $2, $3, $4, $5, $6, $7,
                               $8, $9, $10, $11, $12,
                               '[]'::jsonb, '[]'::jsonb, '[]'::jsonb,
                               '[]'::jsonb, '[]'::jsonb, '[]'::jsonb)""",
                    ip,
                    1,
                    1,
                    1 if campaign_id else 0,
                    is_tor,
                    is_proxy,
                    is_scanner,
                    0.0,
                    new_score / 100,
                    new_score,
                    level,
                    history,
                )

        await self._publish_reputation(ip, new_score, level)

    def _calculate_level(self, score: float) -> str:
        if score >= 80:
            return "critical"
        if score >= 50:
            return "malicious"
        if score >= 20:
            return "suspicious"
        return "neutral"

    async def _publish_reputation(self, ip: str, score: float, level: str):
        await self.redis.xadd(
            "honeypot:reputation",
            {
                "ip": ip,
                "score": str(score),
                "level": level,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            maxlen=10000,
        )