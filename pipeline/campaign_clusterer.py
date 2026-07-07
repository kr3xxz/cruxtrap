from __future__ import annotations

import os
import json
import hashlib
import logging
import asyncio
import uuid
import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict

import asyncpg

from intelligence.correlation.similarity import (
    SessionSimilarityEngine,
    BehavioralVectorizer,
    ReIdentificationScorer,
    GraphRelationshipMapper,
)
from intelligence.correlation.clustering import SessionClusterEngine

logger = logging.getLogger("pipeline.campaign_clusterer")

PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)
CLUSTER_INTERVAL = int(os.environ.get("CAMPAIGN_CLUSTER_INTERVAL", "300"))
CLUSTER_WINDOW_HOURS = int(os.environ.get("CAMPAIGN_CLUSTER_WINDOW", "168"))
MIN_CLUSTER_SIZE = int(os.environ.get("MIN_CLUSTER_SIZE", "2"))
CLUSTER_EPS = float(os.environ.get("CLUSTER_EPS", "0.35"))
CLUSTER_MIN_SAMPLES = int(os.environ.get("CLUSTER_MIN_SAMPLES", "2"))

CAMPAIGN_NAME_TEMPLATES = [
    "Operation {adj} {noun}",
    "Project {adj}{noun}",
    "{adj} Saber",
    "Dark {noun}",
    "Phantom {adj}",
    "Iron {noun}",
    "Silent {adj}",
    "Crimson {noun}",
    "Shadow {adj}",
    "Advanced {adj} Campaign",
    "APT-{adj}-{year}",
    "Campaign {noun}",
    "T{hree_letters}-{year}",
    "{adj}Con",
    "Red {noun}Ops",
    "Blue {noun}",
    "Night {noun}",
]
ADJECTIVES = [
    "Silent",
    "Dark",
    "Phantom",
    "Crimson",
    "Iron",
    "Shadow",
    "Ghost",
    "Venom",
    "Winter",
    "Broken",
    "Hidden",
    "Blind",
    "Frozen",
    "Burning",
    "Eternal",
    "Covert",
    "Savage",
    "Vicious",
    "Rapid",
    "Deep",
    "Rising",
    "Hollow",
    "Static",
    "Wandering",
    "Void",
]
NOUNS = [
    "Panda",
    "Hawk",
    "Viper",
    "Wolf",
    "Fox",
    "Bear",
    "Lynx",
    "Falcon",
    "Cobra",
    "Tiger",
    "Raven",
    "Shark",
    "Jackal",
    "Lion",
    "Eagle",
    "Mantis",
    "Spider",
    "Scorpion",
    "Vulture",
    "Phantom",
    "Shadow",
    "Storm",
    "Winter",
    "Emperor",
    "Crow",
]

CAMPAIGN_PHASES = [
    "reconnaissance",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
]


class CampaignClusterer:
    def __init__(self) -> None:
        self._pg: Optional[asyncpg.Pool] = None
        self._similarity_engine = SessionSimilarityEngine()
        self._vectorizer = BehavioralVectorizer()
        self._reid_scorer = ReIdentificationScorer()
        self._graph_mapper = GraphRelationshipMapper()
        self._cluster_engine = SessionClusterEngine()

    async def initialize(self) -> None:
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        logger.info("CampaignClusterer initialised")

    async def shutdown(self) -> None:
        if self._pg:
            await self._pg.close()

    async def run_forever(self) -> None:
        await self.initialize()
        logger.info(
            "CampaignClusterer running (interval=%ds, window=%dh)",
            CLUSTER_INTERVAL,
            CLUSTER_WINDOW_HOURS,
        )
        while True:
            try:
                await self._cluster_open_sessions()
                await self._enrich_existing_clusters()
                await self._link_multi_ip_campaigns()
            except Exception as e:
                logger.error(f"CampaignClusterer error: {e}", exc_info=True)
            await asyncio.sleep(CLUSTER_INTERVAL)

    async def _fetch_unclustered_sessions(self) -> List[asyncpg.Record]:
        if not self._pg:
            return []
        async with self._pg.acquire() as conn:
            return await conn.fetch(
                """SELECT session_id, src_ip, honeypot, start_time, end_time,
                          commands_list, tools_detected, tags, severity,
                          urls_accessed, files_accessed
                   FROM session_replays
                   WHERE created_at >= LOCALTIMESTAMP - ($1 || ' hours')::interval
                     AND (campaign_clustered IS NULL OR campaign_clustered = FALSE)
                   ORDER BY start_time ASC""",
                str(CLUSTER_WINDOW_HOURS),
            )

    async def _cluster_open_sessions(self) -> None:
        rows = await self._fetch_unclustered_sessions()
        if not rows:
            return

        session_dicts = [self._row_to_session_dict(r) for r in rows]
        self._graph_mapper.ingest_sessions(session_dicts)

        result = self._cluster_engine.cluster_sessions(
            session_dicts,
            eps=CLUSTER_EPS,
            min_samples=CLUSTER_MIN_SAMPLES,
        )

        for cluster_dict in result.get("clusters", []):
            if cluster_dict.get("metadata", {}).get("noise"):
                for sid in cluster_dict["session_ids"]:
                    await self._mark_clustered(sid)
                continue

            cluster = self._build_campaign_from_cluster(cluster_dict, session_dicts)
            if cluster:
                await self._store_cluster(cluster)
                for sid in cluster["session_ids"]:
                    await self._mark_clustered(sid)
                    await self._link_cluster(sid, cluster["id"])

        if result.get("graph"):
            await self._store_infrastructure_graph(result["graph"])

        logger.info(
            "Clustered %d sessions into %d campaigns (%.0f%% noise)",
            len(rows),
            result.get("total_clusters", 0),
            (result.get("noise_count", 0) / max(len(rows), 1)) * 100,
        )

    def _row_to_session_dict(self, row: asyncpg.Record) -> Dict[str, Any]:
        intel = row.get("intelligence_data") or {}
        if isinstance(intel, str):
            try:
                intel = json.loads(intel)
            except Exception:
                intel = {}

        commands = list(row.get("commands_list") or [])
        tools = list(row.get("tools_detected") or [])
        techniques = []
        if isinstance(intel, dict):
            chain = intel.get("attack_chain", {})
            if isinstance(chain, dict):
                for m in chain.get("mappings", []):
                    if isinstance(m, dict) and m.get("technique_id"):
                        techniques.append(m["technique_id"])

        urls = list(row.get("urls_accessed") or [])
        intel_iocs = intel.get("iocs", []) if isinstance(intel, dict) else []
        for ioc in intel_iocs:
            if isinstance(ioc, dict) and ioc.get("ioc_type") in ("url", "domain"):
                val = ioc.get("value", "")
                if val:
                    if ioc["ioc_type"] == "url":
                        urls.append(val)

        return {
            "session_id": row["session_id"],
            "src_ip": row["src_ip"],
            "honeypot": row["honeypot"],
            "start_time": row["start_time"].isoformat() if row["start_time"] else "",
            "end_time": row["end_time"].isoformat() if row["end_time"] else "",
            "commands": commands,
            "tools_detected": tools,
            "techniques_used": techniques,
            "urls": urls,
        }

    def _build_campaign_from_cluster(
        self,
        cluster_dict: Dict[str, Any],
        all_sessions: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        session_ids = cluster_dict["session_ids"]
        cluster_sessions = [
            s for s in all_sessions if s.get("session_id") in session_ids
        ]
        if not cluster_sessions:
            return None

        all_ips: Set[str] = set()
        all_honeypots: Set[str] = set()
        all_commands: List[str] = []
        all_tools: Set[str] = set()
        all_techniques: Set[str] = set()
        start_times: List[datetime] = []
        end_times: List[datetime] = []

        for sess in cluster_sessions:
            ip = sess.get("src_ip", "")
            if ip:
                all_ips.add(ip)

            hp = sess.get("honeypot", "")
            if hp:
                all_honeypots.add(hp)

            cmds = sess.get("commands", []) or []
            all_commands.extend(cmds)

            for t in sess.get("tools_detected", []) or []:
                if t:
                    all_tools.add(t)

            for t in sess.get("techniques_used", []) or []:
                if t:
                    all_techniques.add(t)

            try:
                st = sess.get("start_time", "")
                if st:
                    parsed = datetime.fromisoformat(st.replace("Z", "+00:00"))
                    if parsed.tzinfo:
                        parsed = parsed.replace(tzinfo=None)
                    start_times.append(parsed)
                et = sess.get("end_time", "")
                if et:
                    parsed = datetime.fromisoformat(et.replace("Z", "+00:00"))
                    if parsed.tzinfo:
                        parsed = parsed.replace(tzinfo=None)
                    end_times.append(parsed)
            except (ValueError, TypeError):
                pass

        if not start_times:
            return None

        campaign_start = min(start_times)
        campaign_end = (
            max(end_times) if end_times else campaign_start + timedelta(minutes=5)
        )

        phases = self._detect_phases(all_techniques, all_commands)
        ttp_evolution = self._track_ttp_evolution(cluster_sessions)
        objectives = self._infer_objectives(phases, all_techniques, all_tools)

        seed = hashlib.md5(":".join(sorted(all_ips)).encode()).hexdigest()
        rng = random.Random(int(seed[:8], 16))
        campaign_name = self._generate_name(rng, all_techniques, all_tools, all_ips)
        multi_ip = 1 if len(all_ips) > 1 else 0
        confidence = self._compute_confidence(
            len(cluster_sessions), all_techniques, all_tools, multi_ip
        )
        severity = self._calc_severity(
            len(cluster_sessions), len(all_honeypots), all_techniques, all_tools
        )

        return {
            "id": str(uuid.uuid4()),
            "name": campaign_name,
            "attacker_ips": list(all_ips),
            "primary_ip": max(
                all_ips,
                key=lambda ip: sum(
                    1 for s in cluster_sessions if s.get("src_ip") == ip
                ),
            )
            if all_ips
            else "",
            "start_time": campaign_start,
            "end_time": campaign_end,
            "duration_hours": (campaign_end - campaign_start).total_seconds() / 3600,
            "session_count": len(cluster_sessions),
            "honeypots_touched": list(all_honeypots),
            "techniques_used": list(all_techniques),
            "tools_detected": list(all_tools),
            "confidence": round(confidence, 4),
            "severity": severity,
            "phases": phases,
            "ttp_evolution": ttp_evolution,
            "objectives": objectives,
            "coherence": cluster_dict.get("coherence", 0.0),
            "radius": cluster_dict.get("radius", 0.0),
            "session_ids": session_ids,
            "timeline": self._build_timeline(cluster_sessions),
            "status": "active"
            if (datetime.utcnow() - campaign_end).total_seconds() < 86400
            else "dormant",
            "clustered_at": datetime.utcnow(),
        }

    def _detect_phases(
        self,
        techniques: Set[str],
        commands: List[str],
    ) -> List[Dict[str, Any]]:
        phase_techniques: Dict[str, List[str]] = defaultdict(list)
        tactic_map = {
            "T1595": "reconnaissance",
            "T1046": "reconnaissance",
            "T1082": "reconnaissance",
            "T1087": "reconnaissance",
            "T1190": "initial_access",
            "T1133": "initial_access",
            "T1078": "initial_access",
            "T1059": "execution",
            "T1204": "execution",
            "T1053": "execution",
            "T1098": "persistence",
            "T1505": "persistence",
            "T1136": "persistence",
            "T1543": "privilege_escalation",
            "T1068": "privilege_escalation",
            "T1562": "defense_evasion",
            "T1070": "defense_evasion",
            "T1027": "defense_evasion",
            "T1110": "credential_access",
            "T1003": "credential_access",
            "T1555": "credential_access",
            "T1083": "discovery",
            "T1016": "discovery",
            "T1033": "discovery",
            "T1021": "lateral_movement",
            "T1570": "lateral_movement",
            "T1091": "lateral_movement",
            "T1005": "collection",
            "T1114": "collection",
            "T1071": "command_and_control",
            "T1573": "command_and_control",
            "T1090": "command_and_control",
            "T1041": "exfiltration",
            "T1567": "exfiltration",
            "T1496": "impact",
            "T1486": "impact",
            "T1490": "impact",
            "T1561": "impact",
        }
        for tech in techniques:
            base = tech.split(".")[0]
            phase = tactic_map.get(base, "")
            if phase:
                phase_techniques[phase].append(tech)

        cmd_to_phase = {
            "nmap": "reconnaissance",
            "ping": "reconnaissance",
            "traceroute": "reconnaissance",
            "whoami": "discovery",
            "wget": "execution",
            "curl": "execution",
            "chmod": "execution",
            "chown": "execution",
            "crontab": "persistence",
            "ssh": "lateral_movement",
            "telnet": "lateral_movement",
            "mysql": "collection",
        }
        for cmd in commands:
            cmd_lower = cmd.strip().lower().split()[0] if cmd.strip() else ""
            phase = cmd_to_phase.get(cmd_lower, "")
            if phase:
                phase_techniques[phase] = phase_techniques.get(phase, [])

        result = []
        for phase in CAMPAIGN_PHASES:
            if phase in phase_techniques:
                result.append(
                    {
                        "phase": phase,
                        "techniques": list(set(phase_techniques[phase])),
                        "count": len(set(phase_techniques[phase])),
                    }
                )
        return result

    def _track_ttp_evolution(
        self, sessions: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        sorted_sessions = sorted(
            sessions,
            key=lambda s: s.get("start_time", ""),
        )
        evolution: List[Dict[str, Any]] = []
        seen_techs: Set[str] = set()
        for sess in sorted_sessions:
            techs = sess.get("techniques_used", []) or []
            new_techs = [t for t in techs if t not in seen_techs]
            if new_techs:
                evolution.append(
                    {
                        "session_id": sess.get("session_id", ""),
                        "timestamp": sess.get("start_time", ""),
                        "new_techniques": new_techs,
                        "cumulative_technique_count": len(seen_techs) + len(new_techs),
                    }
                )
                seen_techs.update(new_techs)
        return evolution

    def _infer_objectives(
        self,
        phases: List[Dict[str, Any]],
        techniques: Set[str],
        tools: Set[str],
    ) -> List[str]:
        objectives = []
        phase_objectives = {
            "reconnaissance": "Reconnaissance and target mapping",
            "initial_access": "Gain initial access to network",
            "execution": "Execute malicious code",
            "persistence": "Establish persistence",
            "privilege_escalation": "Escalate privileges",
            "defense_evasion": "Evade detection",
            "credential_access": "Harvest credentials",
            "discovery": "Discover internal resources",
            "lateral_movement": "Move laterally across network",
            "collection": "Collect sensitive data",
            "command_and_control": "Establish C2 communication",
            "exfiltration": "Exfiltrate data",
            "impact": "Disrupt or encrypt systems",
        }
        for p in phases:
            phase_name = p["phase"]
            if phase_name in phase_objectives:
                obj = phase_objectives[phase_name]
                if obj not in objectives:
                    objectives.append(obj)

        tool_objectives = {
            "mimikatz": "Dump credentials",
            "cobaltstrike": "Advanced persistence and C2",
            "nmap": "Network reconnaissance",
            "sqlmap": "SQL injection exploitation",
            "hydra": "Password brute-force",
            "metasploit": "Exploit delivery",
            "wpscan": "WordPress vulnerability scanning",
            "gobuster": "Directory enumeration",
        }
        for tool in tools:
            tl = tool.lower().replace(" ", "").replace("_", "")
            for key, obj in tool_objectives.items():
                if key in tl and obj not in objectives:
                    objectives.append(obj)

        return objectives[:6]

    def _generate_name(
        self, rng: random.Random, techniques: Set[str], tools: Set[str], ips: Set[str]
    ) -> str:
        template = rng.choice(CAMPAIGN_NAME_TEMPLATES)
        adj = rng.choice(ADJECTIVES)
        noun = rng.choice(NOUNS)
        year = str(datetime.utcnow().year)
        three_letters = "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=3))
        return template.format(
            adj=adj, noun=noun, year=year, hree_letters=three_letters
        )

    def _compute_confidence(
        self, session_count: int, techniques: Set[str], tools: Set[str], multi_ip: int
    ) -> float:
        score = 0.30
        score += min(0.20, session_count * 0.04)
        score += min(0.15, len(techniques) * 0.03)
        score += min(0.10, len(tools) * 0.04)
        score += 0.10 if multi_ip > 1 else 0.0
        return min(0.99, score)

    def _calc_severity(
        self,
        session_count: int,
        honeypot_count: int,
        techniques: Set[str],
        tools: Set[str],
    ) -> str:
        score = 0.0
        score += min(30, session_count * 5)
        score += min(20, honeypot_count * 5)
        score += min(25, len(techniques) * 3)
        score += min(15, len(tools) * 3)
        if any("impact" in t.lower() or t.startswith("T1486") for t in techniques):
            score += 20
        if any("exfil" in t.lower() for t in techniques):
            score += 15
        if any("ransom" in t.lower() for t in tools):
            score += 20
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        elif score >= 20:
            return "low"
        return "info"

    def _build_timeline(self, sessions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        sorted_sessions = sorted(sessions, key=lambda s: s.get("start_time", ""))
        return [
            {
                "seq": i + 1,
                "session_id": s.get("session_id", ""),
                "src_ip": s.get("src_ip", ""),
                "honeypot": s.get("honeypot", ""),
                "start": s.get("start_time", ""),
                "tools": s.get("tools_detected", []),
                "techniques_count": len(s.get("techniques_used", [])),
            }
            for i, s in enumerate(sorted_sessions)
        ]

    async def _store_cluster(self, cluster: Dict[str, Any]) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            await conn.execute(
                """INSERT INTO campaign_clusters
                   (id, name, attacker_ips, primary_ip, start_time, end_time,
                    duration_hours, session_count, honeypots_touched,
                    techniques_used, tools_detected, confidence, severity,
                    phases, ttp_evolution, objectives, coherence, radius,
                    session_ids, timeline, status, clustered_at)
                   VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9::jsonb,
                           $10::jsonb,$11::jsonb,$12,$13,$14::jsonb,
                           $15::jsonb,$16::jsonb,$17,$18,$19::jsonb,
                           $20::jsonb,$21,$22)
                   ON CONFLICT (id) DO NOTHING""",
                cluster["id"],
                cluster["name"],
                json.dumps(cluster["attacker_ips"]),
                cluster.get("primary_ip", ""),
                cluster["start_time"],
                cluster["end_time"],
                cluster["duration_hours"],
                cluster["session_count"],
                json.dumps(cluster["honeypots_touched"]),
                json.dumps(cluster["techniques_used"]),
                json.dumps(cluster["tools_detected"]),
                cluster["confidence"],
                cluster["severity"],
                json.dumps(cluster["phases"]),
                json.dumps(cluster["ttp_evolution"]),
                json.dumps(cluster["objectives"]),
                cluster["coherence"],
                cluster["radius"],
                json.dumps(cluster["session_ids"]),
                json.dumps(cluster["timeline"]),
                cluster["status"],
                cluster["clustered_at"],
            )
        logger.info(
            "Stored campaign: %s (%.0f%% conf, %d sessions, %s)",
            cluster["name"],
            cluster["confidence"] * 100,
            cluster["session_count"],
            cluster["severity"],
        )

    async def _link_cluster(self, session_id: str, cluster_id: str) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            await conn.execute(
                "UPDATE session_replays SET campaign_cluster_id = $1 WHERE session_id = $2",
                cluster_id,
                session_id,
            )

    async def _mark_clustered(self, session_id: str) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            await conn.execute(
                "UPDATE session_replays SET campaign_clustered = TRUE WHERE session_id = $1",
                session_id,
            )

    async def _store_infrastructure_graph(self, graph: Dict[str, Any]) -> None:
        async with self._pg.acquire() as conn:
            await conn.execute(
                """INSERT INTO campaign_clusters
                   (id, name, attacker_ips, start_time, end_time, duration_hours,
                    session_count, honeypots_touched, techniques_used, tools_detected,
                    confidence, severity, phases, ttp_evolution, objectives,
                    coherence, radius, session_ids, timeline, clustered_at, status)
                   VALUES (gen_random_uuid()::text, 'InfrastructureGraph',
                           '[]'::jsonb, NOW(), NOW(), 0, 0, '[]'::jsonb,
                           '[]'::jsonb, '[]'::jsonb, 0, 'info',
                           '[]'::jsonb, '[]'::jsonb, '[]'::jsonb,
                           0, 0, $1::jsonb, $2::jsonb, NOW(), 'infrastructure')
                   ON CONFLICT DO NOTHING""",
                json.dumps([]),
                json.dumps(graph),
            )

    async def _enrich_existing_clusters(self) -> None:
        pass

    async def _link_multi_ip_campaigns(self) -> None:
        if not self._pg:
            return
        async with self._pg.acquire() as conn:
            rows = await conn.fetch(
                """SELECT id, name, attacker_ips, primary_ip, techniques_used,
                          tools_detected, session_ids
                   FROM campaign_clusters
                   WHERE (multi_ip_linked IS NULL OR multi_ip_linked = FALSE)
                     AND status = 'active'
                   ORDER BY session_count DESC
                   LIMIT 50""",
            )
        for row in rows:
            ips = row.get("attacker_ips") or []
            if isinstance(ips, str):
                try:
                    ips = json.loads(ips)
                except Exception:
                    ips = [ips]
            if len(ips) < 2:
                async with self._pg.acquire() as conn:
                    await conn.execute(
                        "UPDATE campaign_clusters SET multi_ip_linked = TRUE WHERE id = $1",
                        row["id"],
                    )
                continue

            techs = row.get("techniques_used") or []
            tools_set = row.get("tools_detected") or []
            if isinstance(techs, str):
                try:
                    techs = json.loads(techs)
                except Exception:
                    techs = []
            if isinstance(tools_set, str):
                try:
                    tools_set = json.loads(tools_set)
                except Exception:
                    tools_set = []

            shared_iocs: List[str] = []
            for ip in ips:
                async with self._pg.acquire() as conn:
                    ip_rows = await conn.fetch(
                        """SELECT intelligence_data FROM session_replays
                           WHERE src_ip = $1 AND intelligence_data IS NOT NULL
                           LIMIT 10""",
                        ip,
                    )
                for ip_row in ip_rows:
                    intel = ip_row["intelligence_data"]
                    if isinstance(intel, dict):
                        for ioc in intel.get("iocs", []):
                            if isinstance(ioc, dict) and ioc.get("value"):
                                shared_iocs.append(ioc["value"])

            linkage_score = min(
                1.0,
                0.3 + 0.1 * len(techs) + 0.1 * len(tools_set) + 0.05 * len(shared_iocs),
            )

            async with self._pg.acquire() as conn:
                await conn.execute(
                    """UPDATE campaign_clusters
                       SET multi_ip_linked = TRUE,
                           linkage_score = $1,
                           shared_iocs = $2::jsonb
                       WHERE id = $3""",
                    round(linkage_score, 4),
                    json.dumps(list(set(shared_iocs))[:50]),
                    row["id"],
                )
            if linkage_score > 0.7:
                logger.info(
                    "Multi-IP campaign confirmed: %s (score=%.2f, %d IPs)",
                    row["name"],
                    linkage_score,
                    len(ips),
                )
