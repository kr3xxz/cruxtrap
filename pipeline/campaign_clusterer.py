from __future__ import annotations

import os
import json
import hashlib
import logging
import asyncio
import uuid
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set
from collections import Counter, defaultdict

import asyncpg

from intelligence.correlation.similarity import (
    SessionSimilarityEngine,
    BehavioralVectorizer,
    ReIdentificationScorer,
    GraphRelationshipMapper,
)
from intelligence.correlation.clustering import SessionClusterEngine
from pipeline.schemas import ORIGIN_PRODUCES_CAMPAIGN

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
        self._investigation_counter = await self._get_next_investigation_number()
        logger.info("CampaignClusterer initialised (next INV# %d)", self._investigation_counter)

    async def _get_next_investigation_number(self) -> int:
        if not self._pg:
            return 1
        async with self._pg.acquire() as conn:
            row = await conn.fetchval(
                "SELECT COUNT(*) FROM campaign_clusters WHERE investigation_id IS NOT NULL"
            )
            return (row or 0) + 1

    def _next_investigation_id(self) -> str:
        year = datetime.now(timezone.utc).year
        num = self._investigation_counter
        self._investigation_counter += 1
        return f"INV-{year}-{num:06d}"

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
                          urls_accessed, files_accessed, attack_type,
                          tool_name, country,
                          behaviour_data, origin
                   FROM session_replays
                   WHERE created_at >= LOCALTIMESTAMP - ($1 || ' hours')::interval
                     AND (campaign_clustered IS NULL OR campaign_clustered = FALSE)
                     AND origin IN ('attacker')
                   ORDER BY start_time ASC""",
                str(CLUSTER_WINDOW_HOURS),
            )

    async def _cluster_open_sessions(self) -> None:
        rows = await self._fetch_unclustered_sessions()
        if not rows:
            logger.debug("No unclustered sessions found")
            return

        logger.debug("_cluster_open_sessions: %d unclustered sessions", len(rows))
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

    @staticmethod
    def _parse_jsonb(val: Any) -> Any:
        if val is None:
            return None
        if isinstance(val, str):
            try:
                return json.loads(val)
            except (json.JSONDecodeError, TypeError):
                return val
        if isinstance(val, (list, dict)):
            return val
        return val

    def _row_to_session_dict(self, row: asyncpg.Record) -> Dict[str, Any]:
        commands = self._parse_jsonb(row.get("commands_list")) or []
        tools = self._parse_jsonb(row.get("tools_detected")) or []
        urls = self._parse_jsonb(row.get("urls_accessed")) or []
        behaviour_data = self._parse_jsonb(row.get("behaviour_data")) or {}

        return {
            "session_id": row["session_id"],
            "src_ip": row["src_ip"],
            "honeypot": row["honeypot"],
            "start_time": row["start_time"].isoformat() if row["start_time"] else "",
            "end_time": row["end_time"].isoformat() if row["end_time"] else "",
            "commands": commands,
            "tools_detected": tools,
            "techniques_used": [],
            "urls": urls,
            "attack_type": row.get("attack_type") or "",
            "severity": row.get("severity") or "info",
            "event_type": row.get("attack_type") or "session",
            "tool_name": row.get("tool_name") or "",
            "country": row.get("country") or "",
            "behaviour_data": behaviour_data,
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

        behaviour_summary = self._aggregate_behaviours(cluster_sessions)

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

        now = datetime.now(timezone.utc)
        campaign_status = "active" if (now - campaign_end.replace(tzinfo=timezone.utc)).total_seconds() < 86400 else "dormant"
        investigation_status = "new"
        risk_score = self._compute_risk_score(
            len(cluster_sessions), len(all_honeypots), all_techniques, all_tools, campaign_status
        )
        behavior_score = self._compute_behaviour_score(behaviour_summary)
        command_count = len(all_commands)
        credential_count = sum(
            1 for s in cluster_sessions if any(kw in str(s.get("attack_type", "")).lower() for kw in ("login", "credential", "auth"))
        )
        file_count = sum(
            1 for s in cluster_sessions if any(kw in str(s.get("attack_type", "")).lower() for kw in ("file", "download", "upload"))
        )
        payload_count = sum(
            1 for t in all_tools if t.lower() in ("wget", "curl", "powershell", "certutil", "bitsadmin")
        )
        change_feed = self._build_change_feed(cluster_sessions, now, investigation_status)
        campaign_objective = self._infer_primary_objective(objectives)
        summary = self._generate_investigation_summary(
            cluster_sessions, all_honeypots, all_techniques, all_tools, all_commands,
            command_count, credential_count, file_count, campaign_objective
        )
        mitre_techniques = sorted(all_techniques)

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
            "behaviour_summary": behaviour_summary,
            "status": campaign_status,
            "clustered_at": now,
            "investigation_id": self._next_investigation_id(),
            "last_activity": campaign_end,
            "created_at": now,
            "summary": summary,
            "objective": campaign_objective,
            "behavior_score": round(behavior_score, 4),
            "risk_score": round(risk_score, 4),
            "change_feed": change_feed,
            "command_count": command_count,
            "credential_count": credential_count,
            "file_count": file_count,
            "payload_count": payload_count,
            "mitre_techniques": mitre_techniques,
            "investigation_status": investigation_status,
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
        year = str(datetime.now(timezone.utc).year)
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
                "timestamp": s.get("start_time", ""),
                "event_id": s.get("session_id", ""),
                "honeypot": s.get("honeypot", ""),
                "event_type": s.get("event_type", "session"),
                "attack_type": s.get("attack_type", ""),
                "severity": s.get("severity", "info"),
                "tools": s.get("tools_detected", []),
                "techniques": s.get("techniques_used", []),
            }
            for i, s in enumerate(sorted_sessions)
        ]

    def _aggregate_behaviours(self, sessions: List[Dict[str, Any]]) -> Dict[str, Any]:
        primary_counts: Counter = Counter()
        all_phases = set()
        all_risks = []
        confidences = []
        behavioural_session_count = 0
        secondary_labels: Counter = Counter()

        for sess in sessions:
            bd = sess.get("behaviour_data") or {}
            if not isinstance(bd, dict) or not bd.get("primary_behaviour"):
                continue
            behavioural_session_count += 1
            pb = bd["primary_behaviour"]
            if isinstance(pb, dict) and pb.get("label"):
                primary_counts[pb["label"]] += 1
                if pb.get("phase"):
                    all_phases.add(pb["phase"])
            for sb in bd.get("secondary_behaviours", []):
                if isinstance(sb, dict) and sb.get("label"):
                    secondary_labels[sb["label"]] += 1
            for phase in bd.get("mitre_phases", []):
                if isinstance(phase, str):
                    all_phases.add(phase)
            risk = bd.get("risk", "info")
            if risk not in all_risks:
                all_risks.append(risk)
            confidence = bd.get("confidence")
            if isinstance(confidence, (int, float)):
                confidences.append(confidence)

        if behavioural_session_count == 0:
            return {}

        risk_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        overall_risk = max(all_risks, key=lambda r: risk_order.get(r, 0)) if all_risks else "info"
        avg_confidence = round(sum(confidences) / len(confidences), 1) if confidences else 0.0
        top_primary = primary_counts.most_common(1)

        return {
            "primary_behaviours": dict(primary_counts.most_common(5)),
            "secondary_behaviours": dict(secondary_labels.most_common(10)),
            "observed_phases": sorted(all_phases),
            "overall_risk": overall_risk,
            "average_confidence": avg_confidence,
            "behavioural_session_count": behavioural_session_count,
            "dominant_behaviour": top_primary[0][0] if top_primary else None,
        }

    def _compute_risk_score(
        self, session_count: int, honeypot_count: int, techniques: Set[str], tools: Set[str], status: str
    ) -> float:
        score = 0.0
        score += min(25, session_count * 5)
        score += min(20, honeypot_count * 10)
        score += min(25, len(techniques) * 4)
        score += min(15, len(tools) * 3)
        if any("impact" in t.lower() or t.startswith("T1486") for t in techniques):
            score += 20
        if any("exfil" in t.lower() for t in techniques):
            score += 15
        if any("ransom" in t.lower() for t in tools):
            score += 20
        return min(100, score) / 100.0

    def _compute_behaviour_score(self, behaviour_summary: Dict[str, Any]) -> float:
        if not behaviour_summary:
            return 0.0
        score = 0.30
        conf = behaviour_summary.get("average_confidence", 0)
        if isinstance(conf, (int, float)):
            score += conf * 0.3
        phases = behaviour_summary.get("observed_phases", [])
        score += min(0.2, len(phases) * 0.04)
        pb = behaviour_summary.get("primary_behaviours", {})
        score += min(0.2, len(pb) * 0.05)
        return min(0.99, score)

    def _build_change_feed(self, sessions: List[Dict[str, Any]], now: datetime, inv_status: str) -> List[Dict[str, Any]]:
        feed = []
        feed.append({
            "timestamp": now.isoformat(),
            "event": "Investigation Created",
            "type": "system",
            "icon": "plus",
        })
        sorted_sessions = sorted(sessions, key=lambda s: s.get("start_time", ""))
        for s in sorted_sessions:
            ts = s.get("start_time", "")
            hp = s.get("honeypot", "")
            at = s.get("attack_type", "")
            st = s.get("event_type", "")
            cmds = s.get("commands", [])
            feed.append({
                "timestamp": ts,
                "event": f"{hp.upper()} {'Login' if 'login' in st else 'Connection'} " + (f"({at})" if at else ""),
                "type": st,
                "icon": hp,
            })
            if cmds:
                feed.append({
                    "timestamp": ts,
                    "event": f"Executed {len(cmds)} command{'s' if len(cmds) > 1 else ''}",
                    "type": "command",
                    "icon": "terminal",
                })
        feed.append({
            "timestamp": now.isoformat(),
            "event": "Investigation saved — " + inv_status.upper(),
            "type": "system",
            "icon": "check",
        })
        return feed

    def _infer_primary_objective(self, objectives: List[str]) -> str:
        if not objectives:
            return "Unknown"
        priority = [
            "Exfiltrate data", "Disrupt or encrypt systems", "Establish C2 communication",
            "Escalate privileges", "Move laterally across network",
            "Harvest credentials", "Collect sensitive data",
            "Establish persistence", "Execute malicious code",
            "Evade detection", "Discover internal resources",
            "Gain initial access to network", "Reconnaissance and target mapping",
        ]
        for p in priority:
            for o in objectives:
                if o == p:
                    return o
        return objectives[0]

    def _generate_investigation_summary(
        self,
        sessions: List[Dict[str, Any]],
        honeypots: Set[str],
        techniques: Set[str],
        tools: Set[str],
        commands: List[str],
        command_count: int,
        credential_count: int,
        file_count: int,
        objective: str,
    ) -> str:
        parts = []
        ips = list(set(s.get("src_ip", "") for s in sessions if s.get("src_ip")))
        honeypot_list = ", ".join(sorted(honeypots))
        ip_str = ips[0] if len(ips) == 1 else f"{len(ips)} attacker IPs"

        target_desc = f"the {honeypot_list} honeypot" if len(honeypots) == 1 else f"{len(honeypots)} honeypots ({honeypot_list})"
        parts.append(f"This attacker ({ip_str}) targeted {target_desc}.")

        auth_events = [s for s in sessions if "login" in s.get("event_type", "").lower() or "auth" in s.get("attack_type", "").lower()]
        if auth_events:
            successes = [s for s in auth_events if "success" in s.get("event_type", "").lower()]
            failures = [s for s in auth_events if "failed" in s.get("event_type", "").lower()]
            if successes:
                parts.append(f"Authenticated successfully ({len(successes)} login{'s' if len(successes) > 1 else ''}).")
            if failures:
                parts.append(f"Authentication failed {len(failures)} time{'s' if len(failures) > 1 else ''}.")

        if command_count > 0:
            top_cmds = [c.strip().split()[0] for c in commands if c.strip()]
            cmd_summary = ", ".join(sorted(set(top_cmds))[:5])
            parts.append(f"Executed {command_count} command{'s' if command_count > 1 else ''} ({cmd_summary}).")

        if techniques:
            parts.append(f"Observed {len(techniques)} MITRE technique{'s' if len(techniques) > 1 else ''}.")

        if file_count > 0:
            parts.append(f"Accessed {file_count} file{'s' if file_count > 1 else ''}.")
        if credential_count > 0:
            parts.append(f"{credential_count} credential event{'s' if credential_count > 1 else ''} detected.")

        if objective and objective != "Unknown":
            parts.append(f"Primary objective appears to be: {objective}.")

        return " ".join(parts)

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
                    session_ids, timeline, behaviour_summary, status, clustered_at,
                    multi_ip_linked, investigation_id, last_activity, created_at,
                    summary, objective, behavior_score, risk_score, change_feed,
                    command_count, credential_count, file_count, payload_count,
                    mitre_techniques, investigation_status)
                   VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9::jsonb,
                           $10::jsonb,$11::jsonb,$12,$13,$14::jsonb,
                           $15::jsonb,$16::jsonb,$17,$18,$19::jsonb,
                           $20::jsonb,$21::jsonb,$22,$23,FALSE,
                           $24,$25,$26,$27,$28,$29,$30,$31::jsonb,
                           $32,$33,$34,$35,$36::jsonb,$37)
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
                json.dumps(cluster.get("behaviour_summary", {})),
                cluster["status"],
                cluster["clustered_at"],
                cluster.get("investigation_id", ""),
                cluster["last_activity"],
                cluster["created_at"],
                cluster.get("summary", ""),
                cluster.get("objective", ""),
                cluster["behavior_score"],
                cluster["risk_score"],
                json.dumps(cluster.get("change_feed", [])),
                cluster["command_count"],
                cluster["credential_count"],
                cluster["file_count"],
                cluster["payload_count"],
                json.dumps(cluster.get("mitre_techniques", [])),
                cluster.get("investigation_status", "new"),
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
                    coherence, radius, session_ids, timeline, clustered_at, status,
                    multi_ip_linked)
                   VALUES (gen_random_uuid()::text, 'InfrastructureGraph',
                           '[]'::jsonb, NOW(), NOW(), 0, 0, '[]'::jsonb,
                           '[]'::jsonb, '[]'::jsonb, 0, 'info',
                           '[]'::jsonb, '[]'::jsonb, '[]'::jsonb,
                           0, 0, $1::jsonb, $2::jsonb, NOW(), 'infrastructure',
                           FALSE)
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
                        """SELECT commands_list FROM session_replays
                           WHERE src_ip = $1 LIMIT 10""",
                        ip,
                    )
                for ip_row in ip_rows:
                    cmds = ip_row["commands_list"]
                    if isinstance(cmds, list):
                        for cmd in cmds:
                            if isinstance(cmd, str) and cmd not in shared_iocs:
                                shared_iocs.append(cmd[:100])

            linkage_score = min(
                1.0,
                0.3 + 0.1 * len(techs) + 0.1 * len(tools_set) + 0.05 * len(shared_iocs),
            )

            async with self._pg.acquire() as conn:
                await conn.execute(
                    "UPDATE campaign_clusters SET multi_ip_linked = TRUE WHERE id = $1",
                    row["id"],
                )
            if linkage_score > 0.7:
                logger.info(
                    "Multi-IP campaign confirmed: %s (score=%.2f, %d IPs)",
                    row["name"],
                    linkage_score,
                    len(ips),
                )
