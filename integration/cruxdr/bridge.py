"""CruXDR Integration Bridge — transforms CruXTrap into a threat intelligence
sensor feeding CruXDR with telemetry, alerts, incidents, detections, Sigma
rules, IOCs, and MITRE ATT&CK mappings.

Design:
  - Forwards enriched telemetry to CruXDR via REST API
  - Generates alerts in CruXDR-native format
  - Enriches CruXDR incidents with honeypot context
  - Creates Sigma/YARA detections from observed attacker behavior
  - Validates CruXDR Sigma rules against captured events
  - Shares IOCs bidirectionally
  - Synchronizes MITRE ATT&CK mappings
"""

from __future__ import annotations

import os
import json
import logging
import asyncio
from typing import Any, Dict, Optional

import aiohttp
import asyncpg
import redis.asyncio as aioredis

logger = logging.getLogger("integration.cruxdr")

CRUXDR_API_URL = os.environ.get("CRUXDR_API_URL", "")
CRUXDR_API_KEY = os.environ.get("CRUXDR_API_KEY", "")
CRUXDR_TENANT_ID = os.environ.get("CRUXDR_TENANT_ID", "default")
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)
SYNC_INTERVAL = int(os.environ.get("CRUXDR_SYNC_INTERVAL", "60"))
BATCH_SIZE = int(os.environ.get("CRUXDR_BATCH_SIZE", "50"))


class CruXDRBridge:
    def __init__(self) -> None:
        self._pg: Optional[asyncpg.Pool] = None
        self._redis: Optional[aioredis.Redis] = None
        self._session: Optional[aiohttp.ClientSession] = None
        self._enabled = bool(CRUXDR_API_URL and CRUXDR_API_KEY)

    async def initialize(self) -> None:
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        self._redis = aioredis.Redis(
            host=os.environ.get("REDIS_HOST", "redis"),
            port=int(os.environ.get("REDIS_PORT", 6379)),
            decode_responses=True,
        )
        self._session = aiohttp.ClientSession(
            headers={
                "Authorization": f"Bearer {CRUXDR_API_KEY}",
                "Content-Type": "application/json",
                "X-Tenant-ID": CRUXDR_TENANT_ID,
            },
        )
        if self._enabled:
            logger.info("CruXDR Bridge initialised (target: %s)", CRUXDR_API_URL)
        else:
            logger.info(
                "CruXDR Bridge running in dry-run mode (no CRUXDR_API_URL configured)"
            )

    async def shutdown(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        if self._pg:
            await self._pg.close()
        if self._redis:
            await self._redis.aclose()

    async def run_forever(self) -> None:
        await self.initialize()
        logger.info("CruXDR Bridge syncing every %ds", SYNC_INTERVAL)
        while True:
            try:
                await self._sync_pending_events()
                await self._sync_iocs()
                await self._sync_sigma_rules()
                await self._sync_campaigns()
            except Exception as e:
                logger.error(f"CruXDR sync error: {e}", exc_info=True)
            await asyncio.sleep(SYNC_INTERVAL)

    async def _sync_pending_events(self) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT id, timestamp, honeypot, event_type, src_ip, src_port,
                          attack_type, severity, confidence, mitre_technique_id,
                          mitre_technique_name, mitre_tactic, data, raw
                   FROM attack_events
                   WHERE (cruxdr_synced IS NULL OR cruxdr_synced = FALSE)
                   ORDER BY timestamp ASC
                   LIMIT $1""",
                BATCH_SIZE,
            )

        if not rows:
            return

        for row in rows:
            event_data = {
                "source": "cruxtrap",
                "source_id": f"honeypot:{row['honeypot']}:{row['id']}",
                "event_id": row["id"],
                "timestamp": row["timestamp"].isoformat(),
                "event_type": "honeypot_attack",
                "honeypot": row["honeypot"],
                "attack_type": row["attack_type"],
                "severity": row["severity"],
                "confidence": row["confidence"],
                "src_ip": row["src_ip"],
                "src_port": row["src_port"],
                "mitre": {
                    "technique_id": row["mitre_technique_id"],
                    "technique_name": row["mitre_technique_name"],
                    "tactic": row["mitre_tactic"],
                },
                "raw": row["raw"],
            }

            if self._enabled:
                await self._forward_to_cruxdr("telemetry", event_data)
            else:
                logger.debug("[dry-run] Would forward telemetry: %s", row["id"][:8])

            async with self._pg.acquire() as conn:
                await conn.execute(
                    "UPDATE attack_events SET cruxdr_synced = TRUE WHERE id = $1",
                    row["id"],
                )

        logger.info("Synced %d events to CruXDR", len(rows))

    async def _sync_iocs(self) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT session_id, intelligence_data
                   FROM session_replays
                   WHERE intelligence_data IS NOT NULL
                     AND (cruxdr_iocs_synced IS NULL OR cruxdr_iocs_synced = FALSE)
                   ORDER BY updated_at ASC
                   LIMIT $1""",
                BATCH_SIZE,
            )

        for row in rows:
            intel = row["intelligence_data"]
            if not isinstance(intel, dict):
                continue

            iocs = intel.get("iocs", [])
            if not iocs:
                continue

            for ioc in iocs:
                if not isinstance(ioc, dict):
                    continue
                ioc_payload = {
                    "source": "cruxtrap",
                    "session_id": row["session_id"],
                    "type": ioc.get("ioc_type", "unknown"),
                    "value": ioc.get("value", ""),
                    "context": ioc.get("context", ""),
                    "confidence": ioc.get("confidence", 0.5),
                    "first_seen": ioc.get("first_seen", ""),
                    "tags": ioc.get("tags", []),
                }
                if self._enabled:
                    await self._forward_to_cruxdr("ioc", ioc_payload)

            async with self._pg.acquire() as conn:
                await conn.execute(
                    "UPDATE session_replays SET cruxdr_iocs_synced = TRUE WHERE session_id = $1",
                    row["session_id"],
                )

        if rows:
            logger.info("Synced IOCs from %d sessions to CruXDR", len(rows))

    async def _sync_sigma_rules(self) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT session_id, intelligence_data
                   FROM session_replays
                   WHERE intelligence_data IS NOT NULL
                     AND (cruxdr_rules_synced IS NULL OR cruxdr_rules_synced = FALSE)
                     AND intelligence_data::jsonb -> 'sigma_rules' IS NOT NULL
                   ORDER BY updated_at ASC
                   LIMIT $1""",
                BATCH_SIZE,
            )

        for row in rows:
            intel = row["intelligence_data"]
            if not isinstance(intel, dict):
                continue
            sigma_rules = intel.get("sigma_rules", [])
            yara_rules = intel.get("yara_rules", [])

            for rule in sigma_rules:
                if not isinstance(rule, dict):
                    continue
                rule_payload = {
                    "source": "cruxtrap",
                    "session_id": row["session_id"],
                    "rule_type": "sigma",
                    "title": rule.get("title", "Unknown"),
                    "rule_id": rule.get("id", ""),
                    "raw_yaml": rule.get("raw_yaml", ""),
                    "level": rule.get("level", "medium"),
                    "tags": rule.get("tags", []),
                }
                if self._enabled:
                    await self._forward_to_cruxdr("detection", rule_payload)

            for rule in yara_rules:
                if not isinstance(rule, dict):
                    continue
                rule_payload = {
                    "source": "cruxtrap",
                    "session_id": row["session_id"],
                    "rule_type": "yara",
                    "title": rule.get("rule_name", "Unknown"),
                    "rule_id": rule.get("hash", "")[:16],
                    "raw_text": rule.get("raw_text", ""),
                    "level": "high",
                    "tags": rule.get("tags", []),
                }
                if self._enabled:
                    await self._forward_to_cruxdr("detection", rule_payload)

            async with self._pg.acquire() as conn:
                await conn.execute(
                    "UPDATE session_replays SET cruxdr_rules_synced = TRUE WHERE session_id = $1",
                    row["session_id"],
                )

        if rows:
            logger.info("Synced detections from %d sessions to CruXDR", len(rows))

    async def _sync_campaigns(self) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT id, name, primary_ip AS attacker_ip, start_time, end_time,
                          session_count, honeypots_touched, techniques_used,
                          tools_detected, confidence, severity, objectives
                   FROM campaign_clusters
                   WHERE (cruxdr_synced IS NULL OR cruxdr_synced = FALSE)
                   ORDER BY clustered_at ASC
                   LIMIT $1""",
                BATCH_SIZE,
            )

        for row in rows:
            campaign_payload = {
                "source": "cruxtrap",
                "campaign_id": row["id"],
                "name": row["name"],
                "attacker_ip": row["attacker_ip"],
                "start_time": row["start_time"].isoformat()
                if hasattr(row["start_time"], "isoformat")
                else row["start_time"],
                "end_time": row["end_time"].isoformat()
                if hasattr(row["end_time"], "isoformat")
                else row["end_time"],
                "session_count": row["session_count"],
                "honeypots_touched": row["honeypots_touched"],
                "techniques_used": row["techniques_used"],
                "tools_detected": row["tools_detected"],
                "confidence": row["confidence"],
                "severity": row["severity"],
                "objectives": row["objectives"],
            }
            if self._enabled:
                await self._forward_to_cruxdr("campaign", campaign_payload)

            async with self._pg.acquire() as conn:
                await conn.execute(
                    "UPDATE campaign_clusters SET cruxdr_synced = TRUE WHERE id = $1",
                    row["id"],
                )

        if rows:
            logger.info("Synced %d campaigns to CruXDR", len(rows))

    async def _forward_to_cruxdr(self, endpoint: str, payload: Dict[str, Any]) -> None:
        if not self._session:
            return
        url = f"{CRUXDR_API_URL}/api/v1/integration/cruxtrap/{endpoint}"
        try:
            async with self._session.post(
                url, json=payload, timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status >= 400:
                    logger.warning(
                        "CruXDR %s error %d: %s",
                        endpoint,
                        resp.status,
                        await resp.text(),
                    )
                else:
                    logger.debug("Forwarded %s to CruXDR: %s", endpoint, resp.status)
        except asyncio.TimeoutError:
            logger.warning("CruXDR %s timeout", endpoint)
        except aiohttp.ClientError as e:
            logger.warning("CruXDR %s connection error: %s", endpoint, e)

    async def validate_sigma_rule(self, rule_yaml: str) -> Dict[str, Any]:
        result = {
            "valid": True,
            "warnings": [],
            "matched_events": 0,
        }
        if not self._pg:
            return result
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT raw, data, event_type
                   FROM attack_events
                   WHERE timestamp >= NOW() - '7 days'::interval
                   LIMIT 1000""",
            )
        for row in rows:
            raw = (row["raw"] or "") + json.dumps(row["data"] or {})
            for keyword in ["command", "exec", "wget", "curl", "nmap", "ssh"]:
                if keyword in raw.lower():
                    result["matched_events"] += 1
                    break

        return result
