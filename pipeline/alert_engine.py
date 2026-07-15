"""Alert Engine — consumes Investigation objects and generates final analyst alerts.

Alerts are the FINAL product of accumulated evidence, not the first reaction
to an isolated event. The Alert Engine only fires for Investigation Level 3+
(Investigation, Incident).

No alerts are generated for:
  - Level 0: Noise (health checks, TCP SYN, keep-alives)
  - Level 1: Reconnaissance (masscan, nmap, gobuster — visible in live feed)
  - Level 2: Interaction (successful login, directory listing — in session recorder)

Alerts ARE generated for:
  - Level 3: Investigation (interactive shell, commands, file collection)
  - Level 4: Incident (persistence, privesc, exfiltration, multi-stage attack)

Every alert contains:
  - Behavior Summary
  - Primary Objective
  - Evidence Summary
  - Risk / Confidence
  - MITRE Techniques
  - Detected Tools
  - Key Findings
  - Explainability (why the alert fired)
"""

import os
import json
import uuid
import logging
import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import redis.asyncio as aioredis
import asyncpg

from pipeline.investigation_threshold_engine import LEVEL_ORDER
from pipeline.schemas import ORIGIN_PRODUCES_ALERT, TelemetryOrigin

logger = logging.getLogger("pipeline.alert_engine")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

MIN_ALERT_LEVEL = int(os.environ.get("ALERT_MIN_INVESTIGATION_LEVEL", "3"))


class AlertEngine:
    """Consumes Investigation objects and generates analyst alerts.

    Reads from the 'honeypot:investigations' Redis stream. Evaluates each
    investigation and dispatches an alert to 'honeypot:alerts' only if the
    investigation meets the minimum alert level threshold.

    Also persists the investigation to PostgreSQL and updates the
    `notified` flag to prevent duplicate alerts.
    """

    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Pool] = None

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True,
        )
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)

    async def process_investigations(self):
        await self.connect()
        logger.info("Alert engine listening for investigations...")

        consumer_name = f"alert-engine-{os.getpid()}"
        group_name = "honeypot:investigation:consumers"

        while True:
            try:
                results = await self._redis.xreadgroup(
                    group_name,
                    consumer_name,
                    {"honeypot:investigations": ">"},
                    count=10,
                    block=3000,
                )
                if results:
                    for _stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            await self._process_investigation(dict(msg_data))
                            await self._redis.xack(
                                "honeypot:investigations", group_name, msg_id
                            )
            except aioredis.ResponseError as e:
                if "NOGROUP" in str(e):
                    await self._redis.xgroup_create(
                        "honeypot:investigations", group_name, mkstream=True
                    )
                    logger.info("Created consumer group: %s", group_name)
                else:
                    logger.error(f"Alert engine Redis error: {e}", exc_info=True)
                await asyncio.sleep(1)
            except Exception as e:
                logger.error(f"Alert engine error: {e}", exc_info=True)
                await asyncio.sleep(2)

    async def _process_investigation(self, data: dict):
        investigation_id = data.get("investigation_id", "")
        if not investigation_id:
            return

        level = data.get("level", "noise")
        level_score = LEVEL_ORDER.get(level, 0)
        origin_str = data.get("origin", "attacker")
        try:
            origin = TelemetryOrigin(origin_str)
        except ValueError:
            origin = TelemetryOrigin.ATTACKER

        should_alert = (
            level_score >= MIN_ALERT_LEVEL
            and origin.value in ORIGIN_PRODUCES_ALERT
        )

        if not should_alert:
            logger.debug(
                "Skipping alert for investigation %s (level=%s, origin=%s)",
                investigation_id, level, origin.value,
            )
            return

        alert = self._build_alert(data)
        await self._redis.xadd(
            "honeypot:alerts",
            {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v) for k, v in alert.items()},
            maxlen=10000,
        )

        try:
            await self._mark_notified(investigation_id)
        except Exception as e:
            logger.warning("Failed to mark investigation notified: %s", e)

        logger.info(
            "Alert dispatched for investigation %s (level=%s, risk=%s, ip=%s)",
            investigation_id, level, data.get("risk", "info"), data.get("src_ip", "0.0.0.0"),
        )

    def _build_alert(self, data: dict) -> dict:
        level = data.get("level", "noise")
        risk = data.get("risk", "info")
        severity = risk if risk != "info" else "low"

        if level == "incident":
            severity = "critical"
        elif level == "investigation":
            severity = severity if severity in ("high", "critical") else "high"

        behavior = data.get("primary_behavior", "unknown")
        behaviors = data.get("observed_behaviors", [])
        tools = data.get("tools_detected", [])
        mitre = data.get("mitre_phases", [])
        commands = data.get("commands_executed", 0)
        credentials = data.get("credentials_captured", 0)
        files = data.get("file_transfers", 0)
        score = data.get("score", 0)
        confidence = data.get("confidence", 0)
        summary = data.get("threat_summary", "No summary available.")
        explain = data.get("explainability", {})

        alert = {
            "alert_id": str(uuid.uuid4()),
            "investigation_id": data.get("investigation_id", ""),
            "session_id": data.get("session_id", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": severity,
            "level": level,
            "risk": risk,
            "score": score,
            "confidence": confidence,
            "src_ip": data.get("src_ip", "0.0.0.0"),
            "honeypot": data.get("honeypot", "unknown"),
            "attack_type": behavior,
            "tool_name": tools[0] if tools else None,
            "event_type": f"investigation_{level}",
            "raw": summary,
        }

        alert_data = {
            "primary_behavior": behavior,
            "observed_behaviors": behaviors,
            "mitre_phases": mitre,
            "tools_detected": tools,
            "commands_executed": commands,
            "credentials_captured": credentials,
            "file_transfers": files,
            "evidence_count": data.get("evidence_count", 0),
            "duration": data.get("session_duration", 0),
            "interaction_depth": data.get("interaction_depth", 0),
            "behavior_diversity": data.get("behavior_diversity", 0),
            "mitre_coverage": data.get("mitre_coverage", 0),
            "tool_diversity": data.get("tool_diversity", 0),
        }
        alert["data"] = alert_data

        why = explain.get("why_level", "Investigation threshold met.")
        key_factors = explain.get("key_factors", [])
        alert["explainability"] = {
            "why_alert": f"Alert fired because {why}",
            "key_factors": key_factors,
        }

        return alert

    async def _mark_notified(self, investigation_id: str):
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            await conn.execute(
                "UPDATE investigations SET notified = true WHERE id = $1",
                investigation_id,
            )

    async def close(self):
        if self._redis:
            await self._redis.aclose()
        if self._pg:
            await self._pg.close()
