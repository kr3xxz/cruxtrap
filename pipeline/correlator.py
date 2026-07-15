"""Cross-honeypot attacker correlation -> campaign objects + behavioral similarity."""

import os
import json
import uuid
import logging
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from collections import defaultdict

import redis.asyncio as aioredis
import asyncpg

from intelligence.correlation.similarity import SessionSimilarityEngine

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

# Redis key for tracking last processed stream ID
_LAST_ID_KEY = "correlator:last_id"
_CAMPAIGN_CACHE_PREFIX = "campaign:active:"

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_LIST_FIELDS = [
    "honeypots_touched",
    "techniques_used",
    "mitre_techniques",
    "event_ids",
    "timeline",
    "attack_types",
    "tools_detected",
]


def _ensure_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return [value] if value else []
    if value is None:
        return []
    return list(value)


def _normalize_campaign(campaign: dict) -> dict:
    for f in _LIST_FIELDS:
        if f in campaign:
            campaign[f] = _ensure_list(campaign[f])
    return campaign


class AttackerCorrelator:
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Connection] = None
        self._active_campaigns: Dict[str, dict] = {}
        self._ip_event_cache: Dict[str, List[dict]] = defaultdict(list)
        self._similarity_engine: SessionSimilarityEngine = SessionSimilarityEngine()
        self._merged_campaigns: Dict[str, str] = {}  # campaign_id -> merged_into_id

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST, port=REDIS_PORT, decode_responses=True
        )
        self._pg = await asyncpg.connect(PG_DSN)
        await self._restore_active_campaigns()

    async def _restore_active_campaigns(self):
        """Restore active campaigns from DB on startup."""
        if not self._pg:
            return
        try:
            rows = await self._pg.fetch(
                """SELECT * FROM attacker_campaigns
                   WHERE is_active = true
                   ORDER BY updated_at DESC LIMIT 100"""
            )
            for row in rows:
                cid = row["id"]
                self._active_campaigns[cid] = _normalize_campaign(
                    {
                        "id": cid,
                        "attacker_ip": row["attacker_ip"],
                        "start_time": row["start_time"],
                        "end_time": row["end_time"],
                        "honeypots_touched": row.get("honeypots_touched") or [],
                        "event_count": row["event_count"],
                        "techniques_used": row.get("techniques_used") or [],
                        "mitre_techniques": row.get("mitre_techniques") or [],
                        "severity_score": row["severity_score"],
                        "severity": row["severity"],
                        "event_ids": row.get("event_ids") or [],
                        "timeline": row.get("timeline") or [],
                        "attack_types": row.get("attack_types") or [],
                        "tools_detected": row.get("tools_detected") or [],
                        "is_active": row["is_active"],
                    }
                )
            if rows:
                logger.info(f"Restored {len(rows)} active campaigns from DB")
        except Exception as e:
            logger.warning(f"Could not restore active campaigns: {e}")

    async def get_last_id(self) -> str:
        try:
            last_id = await self._redis.get(_LAST_ID_KEY)
            return last_id if last_id else "0-0"
        except Exception:
            return "0-0"

    async def save_last_id(self, last_id: str):
        try:
            await self._redis.set(_LAST_ID_KEY, last_id)
        except Exception as e:
            logger.warning(f"Failed to save last_id: {e}")

    async def process_stream(self):
        await self.connect()
        logger.info("Starting correlator consumer with persistent last_id")
        last_id = await self.get_last_id()
        logger.info(f"Starting from last_id={last_id}")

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
                    await self.save_last_id(last_id)

            except Exception as e:
                logger.error(f"Correlator error: {e}", exc_info=True)
                await asyncio.sleep(1)

    async def _correlate(self, msg_id: str, msg_data: dict):
        try:
            event = {}
            for k, v in msg_data.items():
                try:
                    event[k] = json.loads(v)
                except (json.JSONDecodeError, TypeError):
                    event[k] = v

            bool_fields = {"is_tor", "is_proxy", "is_scanner", "is_anomaly"}
            for k in bool_fields:
                if isinstance(event.get(k), str):
                    event[k] = event[k].lower() == "true"
            for k in ("src_port", "abuse_confidence", "confidence", "anomaly_score"):
                if k in event and isinstance(event[k], str):
                    stripped = event[k].strip()
                    if not stripped:
                        event[k] = None
                    else:
                        try:
                            event[k] = float(event[k]) if "." in event[k] else int(event[k])
                        except (ValueError, TypeError):
                            event[k] = None

            ip = event.get("src_ip", "")
            if not ip:
                return

            timestamp_str = event.get("timestamp", "")
            try:
                ts = (
                    datetime.fromisoformat(timestamp_str)
                    if timestamp_str
                    else datetime.now(timezone.utc)
                )
                timestamp = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
            except ValueError:
                timestamp = datetime.now(timezone.utc)
            event["timestamp"] = timestamp

            honeypot = event.get("honeypot", "unknown")
            event_type = event.get("event_type", "unknown")
            attack_type = event.get("attack_type") or "unknown"
            tool_name = event.get("tool_name")
            event_id = event.get("id", msg_id)

            self._ip_event_cache[ip].append(
                {
                    "id": event_id,
                    "timestamp": timestamp,
                    "honeypot": honeypot,
                    "event_type": event_type,
                    "attack_type": attack_type,
                    "tool_name": tool_name,
                    "data": event.get("data", {}),
                }
            )
            if len(self._ip_event_cache[ip]) > 50:
                self._ip_event_cache[ip] = self._ip_event_cache[ip][-50:]

            campaign = await self._find_or_create_campaign(
                ip, timestamp, honeypot, event_type
            )

            if campaign:
                campaign_id = campaign["id"]

                campaign["end_time"] = max(campaign["end_time"], timestamp)
                campaign["event_count"] += 1

                if honeypot not in campaign["honeypots_touched"]:
                    campaign["honeypots_touched"].append(honeypot)

                if event_type not in campaign["techniques_used"]:
                    campaign["techniques_used"].append(event_type)

                if attack_type and attack_type != "unknown":
                    at_list = campaign.setdefault("attack_types", [])
                    if attack_type not in at_list:
                        at_list.append(attack_type)

                if tool_name:
                    td_list = campaign.setdefault("tools_detected", [])
                    if tool_name not in td_list:
                        td_list.append(tool_name)

                campaign["timeline"].append(
                    {
                        "timestamp": timestamp.isoformat(),
                        "event_id": event_id,
                        "honeypot": honeypot,
                        "event_type": event_type,
                        "attack_type": attack_type,
                        "tool_name": tool_name,
                    }
                )

                if event_id not in campaign["event_ids"]:
                    campaign["event_ids"].append(event_id)

                campaign["severity_score"] = self._calculate_severity(campaign)
                campaign["severity"] = self._score_to_severity(
                    campaign["severity_score"]
                )

                event["campaign_id"] = campaign_id
                event["severity"] = campaign["severity"]

            # Check if this IP's behavior matches another campaign (cross-IP correlation)
            event_session = {
                "session_id": ip,
                "src_ip": ip,
                "commands": [event.get("raw", "")],
                "tools_detected": campaign.get("tools_detected", []),
                "techniques_used": campaign.get("techniques_used", []),
                "attack_type": attack_type,
                "honeypot": honeypot,
                "timestamp": timestamp.isoformat(),
            }
            await self._check_behavioral_similarity(event_session, campaign_id)

            await self._store_event(event)

        except Exception as e:
            logger.error(f"Correlation failed for {msg_id}: {e}", exc_info=True)

    async def _find_or_create_campaign(
        self, ip: str, timestamp: datetime, honeypot: str, event_type: str
    ) -> dict:
        for cid, campaign in self._active_campaigns.items():
            if campaign["attacker_ip"] == ip:
                if timestamp - campaign["end_time"] <= CAMPAIGN_WINDOW:
                    return campaign
                else:
                    campaign["is_active"] = False
                    await self._update_campaign_db(campaign)
                    del self._active_campaigns[cid]
                    break

        if self._pg:
            row = await self._pg.fetchrow(
                """SELECT id FROM attacker_campaigns
                   WHERE attacker_ip = $1 AND is_active = true
                   ORDER BY end_time DESC LIMIT 1""",
                ip,
            )
            if row:
                cid = row["id"]
                if cid in self._active_campaigns:
                    return self._active_campaigns[cid]
                try:
                    full = await self._pg.fetchrow(
                        "SELECT * FROM attacker_campaigns WHERE id = $1", cid
                    )
                    if full:
                        campaign = _normalize_campaign(
                            {
                                "id": full["id"],
                                "attacker_ip": full["attacker_ip"],
                                "start_time": full["start_time"],
                                "end_time": full["end_time"],
                                "honeypots_touched": full.get("honeypots_touched")
                                or [],
                                "event_count": full["event_count"],
                                "techniques_used": full.get("techniques_used") or [],
                                "mitre_techniques": full.get("mitre_techniques") or [],
                                "severity_score": full["severity_score"],
                                "severity": full["severity"],
                                "event_ids": full.get("event_ids") or [],
                                "timeline": full.get("timeline") or [],
                                "attack_types": full.get("attack_types") or [],
                                "tools_detected": full.get("tools_detected") or [],
                                "is_active": full["is_active"],
                            }
                        )
                        self._active_campaigns[cid] = campaign
                        return campaign
                except Exception as e:
                    logger.warning(f"Failed to load campaign {cid}: {e}")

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
            "attack_types": [],
            "tools_detected": [],
            "is_active": True,
        }
        self._active_campaigns[campaign["id"]] = campaign
        try:
            await self._insert_campaign_db(campaign)
        except Exception as e:
            logger.error(f"Campaign INSERT failed for {campaign['id']}: {e}")
        return campaign

    def _calculate_severity(self, campaign: dict) -> float:
        score = 0.0
        score += len(campaign["honeypots_touched"]) * 15
        score += min(campaign["event_count"], 100) * 0.5

        high_sev_techniques = {
            "sql_injection",
            "ntlm_capture",
            "canary_access",
            "ransomware_probe",
            "code_execution",
            "data_exfiltration",
            "payload_delivery",
        }
        for t in campaign.get("techniques_used", []):
            if t in high_sev_techniques:
                score += 25

        high_sev_attacks = {
            "sql_injection",
            "ransomware_probe",
            "data_exfiltration",
            "code_execution",
            "payload_delivery",
            "privilege_escalation",
            "credential_stuffing",
        }
        for at in campaign.get("attack_types", []):
            if at in high_sev_attacks:
                score += 20

        campaign_tools = campaign.get("tools_detected", [])
        score += len(campaign_tools) * 10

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
        now = datetime.now(timezone.utc)
        await self._pg.execute(
            """INSERT INTO attacker_campaigns
               (id, attacker_ip, start_time, end_time, honeypots_touched,
                event_count, techniques_used, mitre_techniques,
                severity_score, severity, event_ids, timeline, is_active,
                updated_at, attack_types, tools_detected)
               VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::jsonb, $8::jsonb,
                       $9, $10, $11::jsonb, $12::jsonb, $13,
                       $14, $15::jsonb, $16::jsonb)""",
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
            json.dumps(campaign.get("attack_types", [])),
            json.dumps(campaign.get("tools_detected", [])),
        )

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
                   is_active = $10, updated_at = NOW(),
                   attack_types = $11::jsonb, tools_detected = $12::jsonb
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
                json.dumps(campaign.get("attack_types", [])),
                json.dumps(campaign.get("tools_detected", [])),
            )
        except Exception as e:
            logger.error(f"DB update campaign failed: {e}")

    async def _store_event(self, event: dict):
        if not self._pg:
            return
        try:
            event_id = event.get("id") or event.get("event_id") or str(uuid.uuid4())
            now = datetime.now(timezone.utc)
            await self._pg.execute(
                """INSERT INTO attack_events
                   (id, timestamp, honeypot, event_type, src_ip, src_port,
                    raw, data, country, city, latitude, longitude,
                    asn, as_org, is_tor, is_scanner, is_proxy,
                    abuse_confidence, attack_type, confidence,
                    anomaly_score, is_anomaly, severity,
                    mitre_technique_id, mitre_technique_name, mitre_tactic,
                    campaign_id, created_at)
                   VALUES ($1, $2, $3, $4, $5, $6,
                          $7, $8::jsonb, $9, $10, $11, $12,
                          $13, $14, $15, $16, $17,
                          $18, $19, $20,
                          $21, $22, $23,
                          $24, $25, $26,
                          $27, $28)
                   ON CONFLICT (id) DO UPDATE SET
                   campaign_id = EXCLUDED.campaign_id,
                   attack_type = COALESCE(EXCLUDED.attack_type, attack_events.attack_type),
                   severity = COALESCE(EXCLUDED.severity, attack_events.severity),
                   confidence = COALESCE(EXCLUDED.confidence, attack_events.confidence),
                   mitre_technique_id = COALESCE(EXCLUDED.mitre_technique_id, attack_events.mitre_technique_id),
                   mitre_technique_name = COALESCE(EXCLUDED.mitre_technique_name, attack_events.mitre_technique_name),
                   mitre_tactic = COALESCE(EXCLUDED.mitre_tactic, attack_events.mitre_tactic)""",
                event_id,
                event.get("timestamp", now),
                event.get("honeypot", "unknown"),
                event.get("event_type", "unknown"),
                event.get("src_ip", "0.0.0.0"),
                 event.get("src_port") or None,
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
                now,
            )
        except Exception as e:
            logger.error(f"DB store event failed: {e}")

    async def _check_behavioral_similarity(self, session: dict, campaign_id: str):
        """Compare this session against active campaigns from different IPs."""
        try:
            for cid, other_campaign in list(self._active_campaigns.items()):
                if cid == campaign_id:
                    continue
                if cid in self._merged_campaigns:
                    continue
                if other_campaign["attacker_ip"] == session.get("src_ip"):
                    continue

                other_session = {
                    "session_id": other_campaign["attacker_ip"],
                    "src_ip": other_campaign["attacker_ip"],
                    "commands": [],
                    "tools_detected": other_campaign.get("tools_detected", []),
                    "techniques_used": other_campaign.get("techniques_used", []),
                    "timeline": other_campaign.get("timeline", []),
                    "start_time": other_campaign["start_time"].isoformat()
                    if hasattr(other_campaign["start_time"], "isoformat")
                    else str(other_campaign["start_time"]),
                }

                total_sim, scores, _, _ = self._similarity_engine.compute_similarity(
                    session, other_session
                )

                if total_sim >= SIMILARITY_THRESHOLD:
                    logger.info(
                        "Behavioral similarity merge: %s <-> %s (score=%.2f, campaign %s -> %s)",
                        session.get("src_ip"),
                        other_campaign["attacker_ip"],
                        total_sim,
                        campaign_id,
                        cid,
                    )
                    # Merge: mark source campaign as merged into target
                    self._merged_campaigns[campaign_id] = cid
                    other_campaign["honeypots_touched"].extend(
                        h for h in session.get("honeypot", "").split(",")
                        if h and h not in other_campaign["honeypots_touched"]
                    )
                    other_campaign["event_count"] += 1
                    other_campaign["severity_score"] = self._calculate_severity(
                        other_campaign
                    )
                    other_campaign["severity"] = self._score_to_severity(
                        other_campaign["severity_score"]
                    )
                    await self._update_campaign_db(other_campaign)
        except Exception as e:
            logger.debug(f"Behavioral similarity check failed: {e}")

    async def cleanup_old_campaigns(self):
        """Periodically archive inactive campaigns and clean IP cache."""
        while True:
            await asyncio.sleep(3600)
            try:
                now = datetime.now(timezone.utc)
                stale = [
                    cid
                    for cid, c in self._active_campaigns.items()
                    if now - c["end_time"] > CAMPAIGN_WINDOW
                ]
                for cid in stale:
                    self._active_campaigns[cid]["is_active"] = False
                    await self._update_campaign_db(self._active_campaigns[cid])
                    del self._active_campaigns[cid]

                self._ip_event_cache = defaultdict(list)
                logger.info(f"Cleaned {len(stale)} stale campaigns, cleared IP cache")
            except Exception as e:
                logger.warning(f"Cleanup error: {e}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    correlator = AttackerCorrelator()
    loop = asyncio.get_event_loop()
    loop.create_task(correlator.process_stream())
    loop.create_task(correlator.cleanup_old_campaigns())
    loop.run_forever()
