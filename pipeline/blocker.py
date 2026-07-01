"""Auto-blocking pipeline — listens for high-confidence attacks and blocks IPs via iptables."""
import os
import json
import asyncio
import logging
import subprocess
from datetime import datetime, timedelta

import asyncpg
import redis.asyncio as aioredis
from pipeline.models import BlockedIP

logger = logging.getLogger("pipeline.blocker")

PG_DSN = os.environ.get("PG_DSN", "postgresql://cruxtrap:changeme_pr0ducti0n@postgres:5432/cruxtrap")
REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
BLOCK_THRESHOLD = float(os.environ.get("BLOCK_THRESHOLD", "0.85"))
BLOCK_DURATION_HOURS = int(os.environ.get("BLOCK_DURATION_HOURS", "24"))
ENABLE_IPTABLES = os.environ.get("ENABLE_IPTABLES", "false").lower() == "true"

BLOCK_COMMANDS = {
    "iptables": "iptables -A INPUT -s {ip} -j DROP -m comment --comment 'honeypot-auto-block'",
    "ip6tables": "ip6tables -A INPUT -s {ip} -j DROP -m comment --comment 'honeypot-auto-block'",
    "unblock_iptables": "iptables -D INPUT -s {ip} -j DROP -m comment --comment 'honeypot-auto-block'",
    "unblock_ip6tables": "ip6tables -D INPUT -s {ip} -j DROP -m comment --comment 'honeypot-auto-block'",
}


class AutoBlocker:
    def __init__(self):
        self.pg_pool = None
        self.redis = None
        self.blocked_cache = set()

    async def connect(self):
        self.pg_pool = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        self.redis = aioredis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

    async def process_stream(self):
        await self.connect()
        logger.info("Auto-blocker listening for high-confidence attacks...")
        last_id = "0-0"

        while True:
            try:
                results = await self.redis.xread({"honeypot:alerts": last_id}, count=10, block=3000)
                if results:
                    for stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            await self._evaluate_alert(dict(msg_data))
                        last_id = msg_id
            except Exception as e:
                logger.error(f"Blocker error: {e}")
                await asyncio.sleep(3)

    async def _evaluate_alert(self, alert: dict):
        confidence = float(alert.get("confidence", 0))
        severity = alert.get("severity", "info")
        attack_type = alert.get("attack_type", "unknown")
        src_ip = alert.get("src_ip", "")

        if not src_ip or src_ip in self.blocked_cache:
            return

        should_block = False
        reason = ""

        if confidence >= BLOCK_THRESHOLD and severity in ("high", "critical"):
            should_block = True
            reason = f"High-confidence attack ({attack_type}, confidence={confidence:.2f})"

        if severity == "critical":
            should_block = True
            reason = reason or f"Critical severity attack ({attack_type})"

        if should_block:
            await self._block_ip(src_ip, reason, confidence, attack_type, alert)

    async def _block_ip(self, ip: str, reason: str, confidence: float, attack_type: str, alert: dict):
        async with self.pg_pool.acquire() as conn:
            existing = await conn.fetchrow("SELECT id, is_active FROM blocked_ips WHERE ip = $1 AND is_active = true", ip)
            if existing:
                logger.info(f"IP {ip} already blocked, skipping")
                self.blocked_cache.add(ip)
                return

            expires_at = datetime.utcnow() + timedelta(hours=BLOCK_DURATION_HOURS)
            event_ids = [alert.get("event_id", "")]
            await conn.execute(
                """INSERT INTO blocked_ips (id, ip, reason, source, confidence, attack_type, blocked_at, expires_at, is_active, event_ids)
                   VALUES (gen_random_uuid(), $1, $2, 'ml', $3, $4, NOW(), $5, true, $6)""",
                ip, reason, confidence, attack_type, expires_at, json.dumps(event_ids),
            )

        self.blocked_cache.add(ip)

        if ENABLE_IPTABLES:
            await self._apply_iptables_rule(ip, "block")

        logger.warning(f"BLOCKED IP {ip}: {reason}")

        await self.redis.xadd("honeypot:blocks", {
            "ip": ip, "reason": reason, "confidence": str(confidence),
            "attack_type": attack_type, "timestamp": datetime.utcnow().isoformat(),
            "duration_hours": str(BLOCK_DURATION_HOURS),
        }, maxlen=10000)

    async def _apply_iptables_rule(self, ip: str, action: str):
        try:
            is_ipv6 = ":" in ip
            cmd_key = f"unblock_{'ip6tables' if is_ipv6 else 'iptables'}" if action == "unblock" else f"{'ip6tables' if is_ipv6 else 'iptables'}"
            cmd = BLOCK_COMMANDS[cmd_key].format(ip=ip)
            proc = await asyncio.create_subprocess_shell(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode != 0:
                logger.warning(f"iptables command failed: {stderr.decode()}")
            else:
                logger.info(f"iptables {action} for {ip}")
        except Exception as e:
            logger.error(f"iptables error: {e}")

    async def unblock_ip(self, ip: str, reason: str = "expired"):
        async with self.pg_pool.acquire() as conn:
            await conn.execute(
                "UPDATE blocked_ips SET is_active = false, unblocked_at = NOW(), unblock_reason = $1 WHERE ip = $2 AND is_active = true",
                reason, ip,
            )
        self.blocked_cache.discard(ip)

        if ENABLE_IPTABLES:
            await self._apply_iptables_rule(ip, "unblock")

        logger.info(f"UNBLOCKED IP {ip}: {reason}")

    async def cleanup_expired(self):
        while True:
            await asyncio.sleep(300)
            try:
                async with self.pg_pool.acquire() as conn:
                    rows = await conn.fetch(
                        "SELECT ip FROM blocked_ips WHERE is_active = true AND expires_at < NOW()"
                    )
                    for row in rows:
                        await self.unblock_ip(row["ip"], "expired")
            except Exception as e:
                logger.error(f"Cleanup error: {e}")
