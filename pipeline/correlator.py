"""Cross-honeypot attacker correlation -> campaign objects."""
import os
import json
import uuid
import logging
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from collections import defaultdict

import redis.asyncio as aioredis
import asyncpg

logger = logging.getLogger("pipeline.correlator")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

CAMPAIGN_WINDOW = timedelta(hours=4)
SIMILARITY_THRESHOLD = 0.6


class AttackerCorrelator:
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Connection] = None
        self._active_campaigns: Dict[str, dict] = {}
        self._ip_event_cache: Dict[str, List[dict]] = defaultdict(list)

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
        )
        self._pg = await asyncpg.connect(PG_DSN)

    async def process_stream(self):
        await self.connect()
        logger.info("Starting correlator consumer")
        last_id = "0-0"

        while True:
            try:
                results = await self._redis.xread(
                    {"honeypot:events:enriched": last_id},
                    count=100,
                    block=3000,
                )

                if not results:
                    await asyncio.sleep(0.5)
                    continue

                for stream_name, messages in results:
                    for msg_id, msg_data in messages:
                        await self._correlate(msg_id, msg_data)
                    last_id = msg_id

            except Exception as e:
                logger.error(f"Correlator error: {e}")
                await asyncio.sleep(1)

    async def _correlate(self, msg_id: str, msg_data: dict):
        try:
            event = {}
            for k, v in msg_data.items():
                try:
                    event[k] = json.loads(v)
                except (json.JSONDecodeError, TypeError):
                    event[k] = v

            # Normalize string booleans and numbers from enriched stream
            bool_fields = {"is_tor", "is_proxy", "is_scanner", "is_anomaly", "is_canary_trigger"}
            for k in bool_fields:
                if isinstance(event.get(k), str):
                    event[k] = event[k].lower() == "true"
            for k in ("src_port", "abuse_confidence", "confidence", "anomaly_score"):
                if k in event and isinstance(event[k], str):
                    try:
                        event[k] = float(event[k]) if "." in event[k] else int(event[k])
                    except (ValueError, TypeError):
                        pass

            ip = event.get("src_ip", "")
            if not ip:
                return

            timestamp_str = event.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(timestamp_str) if timestamp_str else datetime.utcnow()
                timestamp = ts.replace(tzinfo=None) if ts.tzinfo is not None else ts
            except ValueError:
                timestamp = datetime.utcnow()
            event["timestamp"] = timestamp  # ensure datetime for DB param

            honeypot = event.get("honeypot", "unknown")
            event_type = event.get("event_type", "unknown")
            event_id = event.get("id", msg_id)

            # Update IP event cache (keep last 50 events per IP)
            self._ip_event_cache[ip].append({
                "id": event_id,
                "timestamp": timestamp,
                "honeypot": honeypot,
                "event_type": event_type,
                "data": event.get("data", {}),
            })
            if len(self._ip_event_cache[ip]) > 50:
                self._ip_event_cache[ip] = self._ip_event_cache[ip][-50:]

            # Check for existing active campaign
            campaign = await self._find_or_create_campaign(ip, timestamp, honeypot, event_type)

            if campaign:
                campaign_id = campaign["id"]

                # Update campaign
                campaign["end_time"] = max(campaign["end_time"], timestamp)
                campaign["event_count"] += 1

                if honeypot not in campaign["honeypots_touched"]:
                    campaign["honeypots_touched"].append(honeypot)

                if event_type not in campaign["techniques_used"]:
                    campaign["techniques_used"].append(event_type)

                campaign["timeline"].append({
                    "timestamp": timestamp.isoformat(),
                    "event_id": event_id,
                    "honeypot": honeypot,
                    "event_type": event_type,
                })

                if event_id not in campaign["event_ids"]:
                    campaign["event_ids"].append(event_id)

                # Calculate severity score
                campaign["severity_score"] = self._calculate_severity(campaign)
                campaign["severity"] = self._score_to_severity(campaign["severity_score"])

                # Update in DB
                await self._update_campaign_db(campaign)

                # Assign campaign_id to the event
                event["campaign_id"] = campaign_id

            # Store updated event
            await self._store_event(event)

        except Exception as e:
            logger.error(f"Correlation failed for {msg_id}: {e}")

    async def _find_or_create_campaign(
        self, ip: str, timestamp: datetime, honeypot: str, event_type: str
    ) -> dict:
        # Check active campaigns
        for cid, campaign in self._active_campaigns.items():
            if campaign["attacker_ip"] == ip:
                if timestamp - campaign["end_time"] <= CAMPAIGN_WINDOW:
                    return campaign
                else:
                    campaign["is_active"] = False
                    await self._update_campaign_db(campaign)

        # Check DB for existing active campaign
        if self._pg:
            row = await self._pg.fetchrow(
                """SELECT id FROM attacker_campaigns
                   WHERE attacker_ip = $1 AND is_active = true
                   ORDER BY end_time DESC LIMIT 1""",
                ip,
            )
            if row:
                cid = row["id"]
                # Load from DB
                # For simplicity, create a new one if loaded (full loading is complex)
                pass

        # Create new campaign
        campaign = {
            "id": str(uuid.uuid4()),
            "attacker_ip": ip,
            "start_time": timestamp,
            "end_time": timestamp,
            "honeypots_touched": [honeypot],
            "event_count": 1,
            "techniques_used": [event_type],
            "mitre_techniques": [],
            "severity_score": 0.0,
            "severity": "info",
            "event_ids": [],
            "timeline": [],
            "is_active": True,
        }
        self._active_campaigns[campaign["id"]] = campaign
        await self._insert_campaign_db(campaign)
        return campaign

    def _calculate_severity(self, campaign: dict) -> float:
        score = 0.0
        # More honeypots touched = higher score
        score += len(campaign["honeypots_touched"]) * 15
        # More events = higher score
        score += min(campaign["event_count"], 100) * 0.5
        # Specific techniques are high severity
        high_sev_techniques = {"sql_injection", "ntlm_capture", "canary_access", "ransomware_probe"}
        for t in campaign["techniques_used"]:
            if t in high_sev_techniques:
                score += 25
        return min(score, 100)

    def _score_to_severity(self, score: float) -> str:
        if score >= 75:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        elif score >= 10:
            return "low"
        return "info"

    async def _insert_campaign_db(self, campaign: dict):
        if not self._pg:
            return
        try:
            now =         datetime.utcnow()
            await self._pg.execute(
                """INSERT INTO attacker_campaigns
                   (id, attacker_ip, start_time, end_time, honeypots_touched,
                    event_count, techniques_used, mitre_techniques,
                    severity_score, severity, event_ids, timeline, is_active,
                    updated_at)
                   VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::jsonb, $8::jsonb,
                           $9, $10, $11::jsonb, $12::jsonb, $13,
                           $14)""",
                campaign["id"],
                campaign["attacker_ip"],
                campaign["start_time"],
                campaign["end_time"],
                json.dumps(campaign["honeypots_touched"]),
                campaign["event_count"],
                json.dumps(campaign["techniques_used"]),
                json.dumps(campaign["mitre_techniques"]),
                campaign["severity_score"],
                campaign["severity"],
                json.dumps(campaign["event_ids"]),
                json.dumps(campaign["timeline"]),
                campaign["is_active"],
                now,
            )
        except Exception as e:
            logger.error(f"DB insert campaign failed: {e}")

    async def _update_campaign_db(self, campaign: dict):
        if not self._pg:
            return
        try:
            await self._pg.execute(
                """UPDATE attacker_campaigns SET
                   end_time = $2, honeypots_touched = $3::jsonb,
                   event_count = $4, techniques_used = $5::jsonb,
                   severity_score = $6, severity = $7,
                   event_ids = $8::jsonb, timeline = $9::jsonb,
                   is_active = $10, updated_at = NOW()
                   WHERE id = $1""",
                campaign["id"],
                campaign["end_time"],
                json.dumps(campaign["honeypots_touched"]),
                campaign["event_count"],
                json.dumps(campaign["techniques_used"]),
                campaign["severity_score"],
                campaign["severity"],
                json.dumps(campaign["event_ids"]),
                json.dumps(campaign["timeline"]),
                campaign["is_active"],
            )
        except Exception as e:
            logger.error(f"DB update campaign failed: {e}")

    async def _store_event(self, event: dict):
        if not self._pg:
            return
        try:
            event_id = event.get("id") or event.get("event_id") or str(uuid.uuid4())
            now =         datetime.utcnow()
            await self._pg.execute(
                """INSERT INTO attack_events
                   (id, timestamp, honeypot, event_type, src_ip, src_port,
                    raw, data, country, city, latitude, longitude,
                    asn, as_org, is_tor, is_scanner, is_proxy,
                    abuse_confidence, attack_type, confidence,
                    anomaly_score, is_anomaly, severity,
                    mitre_technique_id, mitre_technique_name, mitre_tactic,
                    campaign_id, is_canary_trigger, created_at)
                   VALUES ($1, $2, $3, $4, $5, $6,
                          $7, $8::jsonb, $9, $10, $11, $12,
                          $13, $14, $15, $16, $17,
                          $18, $19, $20,
                          $21, $22, $23,
                          $24, $25, $26,
                          $27, $28, $29)
                   ON CONFLICT (id) DO UPDATE SET
                   campaign_id = EXCLUDED.campaign_id,
                   is_canary_trigger = EXCLUDED.is_canary_trigger""",
                event_id,
                event.get("timestamp", now),
                event.get("honeypot", "unknown"),
                event.get("event_type", "unknown"),
                event.get("src_ip", "0.0.0.0"),
                event.get("src_port"),
                event.get("raw"),
                json.dumps(event.get("data", {})),
                event.get("country"),
                event.get("city"),
                event.get("latitude"),
                event.get("longitude"),
                event.get("asn"),
                event.get("as_org"),
                event.get("is_tor"),
                event.get("is_scanner"),
                event.get("is_proxy"),
                event.get("abuse_confidence"),
                event.get("attack_type"),
                event.get("confidence"),
                event.get("anomaly_score"),
                event.get("is_anomaly"),
                event.get("severity"),
                event.get("mitre_technique_id"),
                event.get("mitre_technique_name"),
                event.get("mitre_tactic"),
                event.get("campaign_id"),
                event.get("is_canary_trigger"),
                now,
            )
        except Exception as e:
            logger.error(f"DB store event failed: {e}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    correlator = AttackerCorrelator()
    asyncio.run(correlator.process_stream())
