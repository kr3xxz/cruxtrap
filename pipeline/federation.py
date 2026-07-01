"""P2P federation — gossips sightings with peer honeypot instances."""
import os
import json
import asyncio
import logging
from datetime import datetime
from typing import Optional

import aiohttp
import asyncpg
import redis.asyncio as aioredis

logger = logging.getLogger("pipeline.federation")

PG_DSN = os.environ.get("PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
GOSSIP_INTERVAL = int(os.environ.get("GOSSIP_INTERVAL", "300"))
PEER_API_KEY = os.environ.get("PEER_API_KEY", "changeme_federation_key")


class FederationGossip:
    def __init__(self):
        self.pg_pool = None
        self.redis = None
        self.session: Optional[aiohttp.ClientSession] = None

    async def connect(self):
        self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        self.redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        self.session = aiohttp.ClientSession(headers={"X-API-Key": PEER_API_KEY})

    async def run_forever(self):
        await self.connect()
        logger.info("Federation gossip protocol started...")
        await asyncio.gather(
            self._send_sightings_loop(),
            self._receive_sightings_loop(),
        )

    async def _send_sightings_loop(self):
        while True:
            try:
                await self._send_to_peers()
            except Exception as e:
                logger.error(f"Federation send error: {e}")
            await asyncio.sleep(GOSSIP_INTERVAL)

    async def _receive_sightings_loop(self):
        last_id = "0-0"
        while True:
            try:
                results = await self.redis.xread({"honeypot:events:enriched": last_id}, count=20, block=3000)
                if results:
                    for stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            event = dict(msg_data)
                            await self._store_sighting(event)
                        last_id = msg_id
            except Exception as e:
                logger.error(f"Federation receive error: {e}")
                await asyncio.sleep(3)

    async def _store_sighting(self, event: dict):
        async with self.pg_pool.acquire() as conn:
            existing = await conn.fetchrow(
                "SELECT id, last_seen FROM sightings WHERE ip = $1 AND source_peer = 'local' ORDER BY last_seen DESC LIMIT 1",
                event.get("src_ip", ""),
            )
            now = datetime.utcnow()
            if existing:
                await conn.execute(
                    "UPDATE sightings SET last_seen = $1, confidence = $2 WHERE id = $3",
                    now, event.get("confidence", 0), existing["id"],
                )
            else:
                await conn.execute(
"""INSERT INTO sightings (id, ip, attack_type, honeypot, severity, source_peer, confidence, first_seen, last_seen, created_at)
                           VALUES (gen_random_uuid(), $1, $2, $3, $4, 'local', $5, $6, $6, NOW())""",
                    event.get("src_ip", ""), event.get("attack_type", "unknown"),
                    event.get("honeypot", "unknown"), event.get("severity", "info"),
                    float(event.get("confidence", 0)), now,
                )

    async def _send_to_peers(self):
        async with self.pg_pool.acquire() as conn:
            peers = await conn.fetch(
                "SELECT id, name, url, api_key FROM federation_peers WHERE is_active = true"
            )
            sightings = await conn.fetch(
                "SELECT * FROM sightings WHERE source_peer = 'local' AND last_seen > NOW() - INTERVAL '10 minutes'"
            )

        if not peers or not sightings:
            return

        payload = {
            "peer_name": os.environ.get("HONEYPOT_NAME", "honeypot-1"),
            "sightings": [
                {
                    "ip": s["ip"], "attack_type": s["attack_type"],
                    "honeypot": s["honeypot"], "severity": s["severity"],
                    "confidence": float(s["confidence"]),
                    "first_seen": s["first_seen"].isoformat(),
                    "last_seen": s["last_seen"].isoformat(),
                }
                for s in sightings
            ],
        }

        for peer in peers:
            try:
                async with self.session.post(
                    f"{peer['url']}/api/federation/sightings",
                    json=payload,
                    headers={"X-API-Key": peer["api_key"]},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        async with self.pg_pool.acquire() as conn:
                            await conn.execute(
                                "UPDATE federation_peers SET last_seen = NOW(), total_sightings_sent = total_sightings_sent + $1 WHERE id = $2",
                                len(sightings), peer["id"],
                            )
                        logger.debug(f"Sent {len(sightings)} sightings to {peer['name']}")
                    else:
                        logger.warning(f"Peer {peer['name']} returned {resp.status}")
            except Exception as e:
                logger.warning(f"Failed to reach peer {peer['name']}: {e}")

    async def receive_sightings(self, payload: dict) -> dict:
        peer_name = payload.get("peer_name", "unknown")
        sightings = payload.get("sightings", [])
        count = 0

        async with self.pg_pool.acquire() as conn:
            peer = await conn.fetchrow(
                "SELECT id FROM federation_peers WHERE name = $1 AND is_active = true", peer_name,
            )

            for s in sightings:
                try:
                    await conn.execute(
                        """INSERT INTO sightings (id, ip, attack_type, honeypot, severity, source_peer, confidence, first_seen, last_seen, created_at)
                           VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, NOW())
                           ON CONFLICT DO NOTHING""",
                        s["ip"], s["attack_type"], s["honeypot"],
                        s["severity"], peer_name, s.get("confidence", 0),
                        s.get("first_seen", datetime.utcnow().isoformat()),
                        s.get("last_seen", datetime.utcnow().isoformat()),
                    )
                    count += 1
                except Exception:
                    pass

            if peer:
                await conn.execute(
                    "UPDATE federation_peers SET last_seen = NOW(), total_sightings_received = total_sightings_received + $1 WHERE id = $2",
                    count, peer["id"],
                )

        return {"status": "ok", "received": count}
