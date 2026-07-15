"""Graph-based cross-honeypot attacker correlation engine."""

import json
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import networkx as nx
import asyncpg

logger = logging.getLogger(__name__)

# Similarity scoring weights
WEIGHTS = {
    "same_ip": 0.40,
    "same_subnet": 0.15,
    "same_asn": 0.10,
    "same_credentials": 0.15,
    "same_payload_hash": 0.10,
    "timing_proximity": 0.05,
    "same_user_agent": 0.05,
}

THRESHOLD = 0.35  # minimum score to link sessions
TIME_WINDOW = timedelta(hours=4)  # max time gap between linked sessions


class CorrelationGraph:
    """Builds and queries a graph of correlated attacker sessions."""

    def __init__(self):
        self.graph = nx.Graph()
        self.pg_pool: Optional[asyncpg.Pool] = None

    async def connect_db(self, dsn: str):
        self.pg_pool = await asyncpg.create_pool(dsn)

    async def close(self):
        if self.pg_pool:
            await self.pg_pool.close()

    def _session_node_id(self, session_id: str) -> str:
        return f"session:{session_id}"

    def _ip_node_id(self, ip: str) -> str:
        return f"ip:{ip}"

    def _subnet_from_ip(self, ip: str) -> Optional[str]:
        try:
            parts = ip.split(".")
            if len(parts) == 4:
                return ".".join(parts[:3]) + ".0/24"
        except Exception:
            return None
        return None

    def _payload_hash(self, payload: str) -> Optional[str]:
        if not payload:
            return None
        return hashlib.sha256(payload.encode()).hexdigest()[:16]

    async def process_event(self, event: dict) -> dict | None:
        """Process a single event, return campaign info if a new link is found."""

        session_id = event.get("session_id")
        src_ip = event.get("src_ip")
        if not session_id or not src_ip:
            return None

        session_node = self._session_node_id(session_id)
        ip_node = self._ip_node_id(src_ip)
        subnet = self._subnet_from_ip(src_ip)
        payload = event.get("raw_payload", "")
        payload_hash = self._payload_hash(payload)
        credentials = (
            event.get("extra", {}).get("username_tried", "")
            + ":"
            + event.get("extra", {}).get("password_tried", "")
        )
        user_agent = event.get("extra", {}).get("user_agent", "")
        asn = event.get("geoip", {}).get("asn", None)
        timestamp = event.get("timestamp", datetime.now(timezone.utc).isoformat())
        honeypot = event.get("honeypot", "unknown")
        event_type = event.get("event_type", "unknown")

        # Add session node with metadata
        self.graph.add_node(
            session_node,
            session_id=session_id,
            src_ip=src_ip,
            timestamp=timestamp,
            honeypot=honeypot,
            event_type=event_type,
            payload_hash=payload_hash,
            credentials=credentials,
            user_agent=user_agent,
            asn=asn,
            subnet=subnet,
        )

        # Add IP node
        self.graph.add_node(ip_node, ip=src_ip, subnet=subnet, asn=asn)

        # Link session to its IP
        self.graph.add_edge(session_node, ip_node, weight=1.0, signal="same_ip")

        # Find and score candidate related sessions
        candidates = []
        for node, data in self.graph.nodes(data=True):
            if node == session_node:
                continue
            if not data.get("session_id"):
                continue

            score = self._similarity_score(event, data)
            if score >= THRESHOLD:
                candidate_id = data["session_id"]
                self.graph.add_edge(
                    session_node, node, weight=score, signal="correlation"
                )
                candidates.append({"session_id": candidate_id, "score": score})

        # If links found, extract campaign info
        if candidates:
            campaign_id = self._get_campaign_id(session_node)
            return {
                "campaign_id": campaign_id,
                "session_id": session_id,
                "linked_sessions": candidates,
                "ip": src_ip,
                "honeypots_involved": list(
                    set(
                        self.graph.nodes[n].get("honeypot", "?")
                        for n in nx.node_connected_component(self.graph, session_node)
                        if self.graph.nodes[n].get("session_id")
                    )
                ),
            }
        return None

    def _similarity_score(self, event_a: dict, node_b_data: dict) -> float:
        """Compute weighted similarity between two sessions."""
        score = 0.0

        # 1. Same source IP
        if event_a.get("src_ip") == node_b_data.get("src_ip"):
            score += WEIGHTS["same_ip"]

        # 2. Same /24 subnet
        subnet_a = self._subnet_from_ip(event_a.get("src_ip", ""))
        subnet_b = node_b_data.get("subnet")
        if (
            subnet_a
            and subnet_b
            and subnet_a == subnet_b
            and event_a.get("src_ip") != node_b_data.get("src_ip")
        ):
            score += WEIGHTS["same_subnet"]

        # 3. Same ASN
        asn_a = event_a.get("geoip", {}).get("asn")
        asn_b = node_b_data.get("asn")
        if asn_a and asn_b and asn_a == asn_b:
            score += WEIGHTS["same_asn"]

        # 4. Same credentials
        creds_a = (
            (event_a.get("extra", {}).get("username_tried", "") or "")
            + ":"
            + (event_a.get("extra", {}).get("password_tried", "") or "")
        )
        creds_b = node_b_data.get("credentials", "")
        if creds_a and creds_b and creds_a == creds_b:
            score += WEIGHTS["same_credentials"]

        # 5. Same payload hash
        hash_a = self._payload_hash(event_a.get("raw_payload", ""))
        hash_b = node_b_data.get("payload_hash")
        if hash_a and hash_b and hash_a == hash_b:
            score += WEIGHTS["same_payload_hash"]

        # 6. Timing proximity
        ts_a = event_a.get("timestamp", "")
        ts_b = node_b_data.get("timestamp", "")
        if ts_a and ts_b:
            try:
                dt_a = datetime.fromisoformat(ts_a)
                dt_b = datetime.fromisoformat(ts_b) if isinstance(ts_b, str) else ts_b
                if isinstance(dt_b, datetime):
                    gap = abs((dt_a - dt_b).total_seconds())
                    if gap < 300:  # 5 minutes
                        score += WEIGHTS["timing_proximity"]
            except (ValueError, TypeError):
                pass

        # 7. Same User-Agent
        ua_a = event_a.get("extra", {}).get("user_agent", "")
        ua_b = node_b_data.get("user_agent", "")
        if ua_a and ua_b and ua_a == ua_b:
            score += WEIGHTS["same_user_agent"]

        return score

    def _get_campaign_id(self, session_node: str) -> str:
        """Generate a campaign ID from the connected component."""
        component = nx.node_connected_component(self.graph, session_node)
        session_ids = [
            self.graph.nodes[n].get("session_id", "")
            for n in component
            if self.graph.nodes[n].get("session_id")
        ]
        seed = "|".join(sorted(session_ids))
        return hashlib.sha256(seed.encode()).hexdigest()[:16]

    def get_campaign_stats(self) -> list[dict]:
        """Return stats about all detected campaigns."""
        components = list(nx.connected_components(self.graph))
        campaigns = []
        for comp in components:
            sessions = [n for n in comp if self.graph.nodes[n].get("session_id")]
            if not sessions:
                continue
            ips = list(set(self.graph.nodes[n].get("src_ip") for n in sessions))
            honeypots = list(set(self.graph.nodes[n].get("honeypot") for n in sessions))
            seed = "|".join(
                sorted([self.graph.nodes[n]["session_id"] for n in sessions])
            )
            campaign_id = hashlib.sha256(seed.encode()).hexdigest()[:16]
            campaigns.append(
                {
                    "campaign_id": campaign_id,
                    "session_count": len(sessions),
                    "unique_ips": len(ips),
                    "honeypots": honeypots,
                    "ips": ips,
                }
            )
        return campaigns

    async def persist_campaign(self, campaign_info: dict):
        """Store campaign data to PostgreSQL."""
        if not self.pg_pool:
            return
        campaign_id = campaign_info["campaign_id"]
        event_ids = json.dumps(
            [s["session_id"] for s in campaign_info.get("linked_sessions", [])]
        )
        ips = json.dumps([campaign_info.get("ip")])
        honeypots = json.dumps(campaign_info.get("honeypots_involved", []))
        now = datetime.now(timezone.utc)
        linked = json.dumps(campaign_info.get("linked_sessions", []))
        score = max(
            s["score"]
            for s in campaign_info.get("linked_sessions", [{"score": 0}])
        )

        async with self.pg_pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO attacker_campaigns (id, attacker_ip, start_time, end_time,
                   honeypots_touched, event_count, severity_score, severity, event_ids,
                   techniques_used, mitre_techniques, timeline, is_active,
                   attack_types, tools_detected)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                ON CONFLICT (id) DO UPDATE SET
                    end_time = $4, event_count = $6, severity_score = $7,
                    event_ids = $9, timeline = $12, updated_at = NOW()
            """,
                campaign_id,
                campaign_info.get("ip"),
                now,
                now,
                honeypots,
                len(campaign_info.get("linked_sessions", [])),
                score,
                "medium",
                event_ids,
                "[]",
                "[]",
                linked,
                True,
                "[]",
                "[]",
            )
