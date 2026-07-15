"""Investigation API — AI-powered attacker dossier, attack story, timeline, and evidence panel."""

from __future__ import annotations

import json
import gzip
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, HTTPException

from api.dependencies import get_pg, get_redis, cache_or_fetch

logger = logging.getLogger("api.investigation")
router = APIRouter(prefix="/api/investigation", tags=["investigation"])

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

MITRE_TACTIC_ORDER = [
    "reconnaissance",
    "resource_development",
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

PHASE_LABELS: Dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command & Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def _safe_json(val: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val
    if isinstance(val, datetime):
        return val.isoformat()
    return val


def _parse_intel(intel: Any) -> Dict[str, Any]:
    if isinstance(intel, str):
        try:
            return json.loads(intel)
        except Exception:
            return {}
    return intel if isinstance(intel, dict) else {}


def _compute_risk_score(profile: Dict[str, Any]) -> Dict[str, Any]:
    score = float(profile.get("reputation_score") or 0)

    signals: List[str] = []
    if profile.get("is_tor"):
        signals.append("tor_exit_node")
    if profile.get("is_proxy"):
        signals.append("known_proxy")
    if profile.get("is_scanner"):
        signals.append("port_scanner")
    if (profile.get("total_sessions") or 0) >= 50:
        signals.append("high_session_volume")
    if (profile.get("total_commands") or 0) > 10:
        signals.append("interactive_attacker")
    tools = profile.get("tools_detected") or []
    if isinstance(tools, str):
        tools = json.loads(tools)
    if len(tools) >= 3:
        signals.append("multiple_tools")
    techniques = profile.get("techniques_used") or []
    if isinstance(techniques, str):
        techniques = json.loads(techniques)
    if len(techniques) >= 5:
        signals.append("broad_technique_coverage")

    score = min(max(score, 0), 100)
    classification = (
        "critical"
        if score >= 70
        else "high"
        if score >= 50
        else "medium"
        if score >= 30
        else "suspicious"
        if score >= 10
        else "low"
    )

    return {
        "score": round(score, 1),
        "classification": classification,
        "signals": signals,
    }


def _build_attack_story(
    session: Dict[str, Any], intel: Dict[str, Any]
) -> Dict[str, Any]:
    honeypot = session.get("honeypot", "unknown").upper()
    src_ip = session.get("src_ip", "unknown")

    attack_chain = intel.get("attack_chain", {})
    mappings = (
        attack_chain.get("mappings", []) if isinstance(attack_chain, dict) else []
    )
    intents = intel.get("intents", [])
    iocs = intel.get("iocs", [])
    narrative = intel.get("narrative", "")

    techniques = [m.get("technique_id", "") for m in mappings if isinstance(m, dict)]
    tactics = list(
        dict.fromkeys(
            [
                m.get("tactic", "")
                for m in mappings
                if isinstance(m, dict) and m.get("tactic")
            ]
        )
    )
    tools = session.get("tools_detected") or []
    if isinstance(tools, str):
        tools = json.loads(tools)

    commands = session.get("commands_list") or []
    if isinstance(commands, str):
        commands = json.loads(commands)

    evidence: List[Dict[str, Any]] = []
    for cmd in commands[:10]:
        evidence.append({"type": "command", "value": str(cmd)[:200]})
    for t in tools[:5]:
        evidence.append({"type": "tool", "value": str(t)})
    for ioc in iocs[:10] if isinstance(iocs, list) else []:
        if isinstance(ioc, dict):
            evidence.append(
                {
                    "type": ioc.get("ioc_type", "ioc"),
                    "value": str(ioc.get("value", ""))[:200],
                }
            )

    detected_objectives = [i.get("intent", "") for i in intents if isinstance(i, dict)]

    confidence = intel.get("confidence", 0) or 0
    severity = session.get("severity", "medium")
    action_count = session.get("action_count", 0)
    has_payloads = session.get("has_payloads", False)
    has_c2 = session.get("has_c2_beacon", False)

    return {
        "session_id": session.get("session_id", ""),
        "title": f"Attack Report: {honeypot} Session from {src_ip}",
        "overview": narrative
        or _generate_fallback_narrative(
            honeypot, src_ip, intents, techniques, tools, commands
        ),
        "tactics_observed": tactics or ["initial_access"],
        "techniques_observed": techniques[:15],
        "detected_objectives": detected_objectives
        or _infer_objectives(tools, commands, techniques),
        "confidence": round(float(confidence) * 100, 1)
        if confidence
        else _compute_empirical_confidence(session, evidence),
        "severity": severity,
        "evidence": evidence[:25],
        "ioc_count": len(iocs) if isinstance(iocs, list) else 0,
        "tool_count": len(tools),
        "command_count": len(commands),
        "action_count": action_count,
        "has_payload_download": has_payloads,
        "has_c2_beacon": has_c2,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _generate_fallback_narrative(
    honeypot: str,
    src_ip: str,
    intents: List[Any],
    techniques: List[str],
    tools: List[str],
    commands: List[str],
) -> str:
    parts = []
    parts.append(f"Attacker at {src_ip} connected to {honeypot} service.")
    if commands:
        parts.append(f"Executed {len(commands)} command(s) during the session.")
    if tools:
        parts.append(f"Used tools: {', '.join(tools[:5])}.")
    if techniques:
        parts.append(f"Mapped to MITRE techniques: {', '.join(techniques[:5])}.")
    if intents:
        intent_names = [
            i.get("intent", str(i))[:40] for i in intents[:3] if isinstance(i, dict)
        ]
        if intent_names:
            parts.append(f"Detected intent(s): {', '.join(intent_names)}.")
    return " ".join(parts)


def _infer_objectives(
    tools: List[str], commands: List[str], techniques: List[str]
) -> List[str]:
    objectives = []
    tl = [t.lower() for t in tools]
    tl_set = set(tl)

    if (
        "hydra" in tl_set
        or "medusa" in tl_set
        or "ncrack" in tl_set
        or any("brute" in c for c in tl)
        or "ftp_bruteforcer" in tl_set
    ):
        objectives.append("credential_brute_force")
    if (
        any("wget" in c for c in commands)
        or any("curl" in c for c in commands)
        or any("download" in c for c in commands)
    ):
        objectives.append("payload_download")
    if any("chmod" in c for c in commands) or any("chown" in c for c in commands):
        objectives.append("privilege_escalation")
    if any("cron" in c for c in commands) or any("systemctl" in c for c in commands):
        objectives.append("persistence")
    if "nmap" in tl_set or "masscan" in tl_set or "zmap" in tl_set:
        objectives.append("reconnaissance")
    if any("xmrig" in c for c in commands) or any("miner" in c for c in commands):
        objectives.append("cryptomining")
    if "ftp_data_exfil" in tl_set or any("RETR" in c for c in commands):
        objectives.append("data_exfiltration")
    if "ftp_anonymous_scan" in tl_set or "ftp_path_traversal" in tl_set:
        objectives.append("initial_access")
    if "ftp_payload_upload" in tl_set or any("STOR" in c for c in commands):
        objectives.append("payload_delivery")
    if not objectives:
        objectives.append("initial_access")
    return objectives


def _compute_empirical_confidence(
    session: Dict[str, Any], evidence: List[Any]
) -> float:
    base = 30.0
    if session.get("action_count", 0) > 5:
        base += 15
    if session.get("command_count", 0) > 3:
        base += 15
    if session.get("has_payloads"):
        base += 15
    if session.get("has_c2_beacon"):
        base += 15
    if (
        session.get("tools_detected")
        and len(
            json.loads(session["tools_detected"])
            if isinstance(session["tools_detected"], str)
            else session["tools_detected"]
        )
        > 0
    ):
        base += 10
    if session.get("credentials_captured"):
        base += 10
    tools_len = 0
    try:
        td = session.get("tools_detected") or []
        if isinstance(td, str):
            td = json.loads(td)
        tools_len = len(td)
    except Exception:
        pass
    base += tools_len * 5
    return min(base, 99.0)


def _build_mitre_timeline(
    session: Dict[str, Any], intel: Dict[str, Any]
) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    attack_chain = intel.get("attack_chain", {})
    mappings = (
        attack_chain.get("mappings", []) if isinstance(attack_chain, dict) else []
    )
    intents = intel.get("intents", [])
    actions_raw = session.get("actions_compressed")
    actions: List[Dict[str, Any]] = []
    if actions_raw and isinstance(actions_raw, (bytes, bytearray)):
        try:
            actions = json.loads(gzip.decompress(actions_raw))
        except Exception:
            actions = []
    elif isinstance(actions_raw, str):
        try:
            raw_bytes = (
                actions_raw.encode("latin1")
                if not actions_raw.startswith("[")
                else actions_raw.encode()
            )
            actions = (
                json.loads(gzip.decompress(raw_bytes))
                if actions_raw[0] != "["
                else json.loads(actions_raw)
            )
        except Exception:
            try:
                actions = json.loads(actions_raw)
            except Exception:
                pass

    tactic_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for m in mappings:
        if isinstance(m, dict):
            tactic = m.get("tactic", "unknown")
            tactic_groups[tactic].append(
                {
                    "technique_id": m.get("technique_id", ""),
                    "technique_name": m.get("technique_name", ""),
                    "confidence": m.get("confidence", 0),
                    "evidence": m.get("evidence", []),
                }
            )

    for action in actions:
        if isinstance(action, dict):
            atype = action.get("type", "")
            ts = action.get("timestamp", "")
            mitre_tactic = action.get("mitre_tactic") or _map_action_to_tactic(atype)
            mitre_technique = action.get("mitre_technique") or _map_action_to_technique(
                atype
            )
            action["mitre_tactic"] = mitre_tactic
            action["mitre_technique"] = mitre_technique
            key = mitre_tactic or "other"
            tactic_groups[key].append(
                {
                    "technique_id": mitre_technique,
                    "technique_name": _technique_name(mitre_technique),
                    "action_type": atype,
                    "timestamp": ts.isoformat()
                    if hasattr(ts, "isoformat")
                    else str(ts),
                    "raw": str(action.get("raw", ""))[:200]
                    or str(action.get("data", {}))[:200],
                }
            )

    for intent in intents:
        if isinstance(intent, dict):
            phase = intent.get("phase", "")
            if phase:
                tactic_groups[phase].append(
                    {
                        "technique_id": "",
                        "intent": intent.get("intent", ""),
                        "confidence": intent.get("confidence", 0),
                    }
                )

    for tactic in MITRE_TACTIC_ORDER:
        if tactic in tactic_groups:
            timeline.append(
                {
                    "phase": tactic,
                    "label": PHASE_LABELS.get(tactic, tactic.replace("_", " ").title()),
                    "techniques": tactic_groups[tactic],
                    "technique_count": len(tactic_groups[tactic]),
                }
            )

    for tactic, entries in tactic_groups.items():
        if (
            tactic not in PHASE_LABELS
            and tactic not in MITRE_TACTIC_ORDER
            and tactic != "unknown"
        ):
            lower = tactic.lower().replace(" ", "_")
            timeline.append(
                {
                    "phase": lower,
                    "label": tactic.replace("_", " ").title(),
                    "techniques": entries,
                    "technique_count": len(entries),
                }
            )

    return timeline


ACTION_TACTIC_MAP: Dict[str, str] = {
    "login": "initial_access",
    "auth": "initial_access",
    "command": "execution",
    "execute": "execution",
    "download": "command_and_control",
    "upload": "collection",
    "file": "collection",
    "cron": "persistence",
    "ssh_key": "persistence",
    "enum": "discovery",
    "scan": "reconnaissance",
    "probe": "reconnaissance",
    "brute": "credential_access",
    "password": "credential_access",
    "exfil": "exfiltration",
    "c2": "command_and_control",
    "payload": "execution",
    "shell": "execution",
    "ftp_connect": "reconnaissance",
    "ftp_disconnect": "impact",
    "ftp_login": "credential_access",
    "ftp_auth": "credential_access",
    "ftp_file_get": "collection",
    "ftp_file_put": "collection",
    "ftp_retr": "collection",
    "ftp_stor": "collection",
}


def _map_action_to_tactic(action_type: str) -> str:
    for key, tactic in ACTION_TACTIC_MAP.items():
        if key in action_type.lower():
            return tactic
    return "execution"


ACTION_TECHNIQUE_MAP: Dict[str, str] = {
    "login": "T1078",
    "brute": "T1110",
    "download": "T1105",
    "upload": "T1560",
    "cron": "T1053",
    "ssh_key": "T1098",
    "scan": "T1046",
    "enum": "T1087",
    "command": "T1059",
    "shell": "T1059",
    "payload": "T1204",
    "c2": "T1071",
    "exfil": "T1041",
    "password": "T1003",
    "file": "T1005",
    "ftp_connect": "T1046",
    "ftp_disconnect": "T1485",
    "ftp_login": "T1110",
    "ftp_auth": "T1078",
    "ftp_file_get": "T1048",
    "ftp_file_put": "T1204",
    "ftp_retr": "T1048",
    "ftp_stor": "T1204",
}


def _map_action_to_technique(action_type: str) -> str:
    for key, tid in ACTION_TECHNIQUE_MAP.items():
        if key in action_type.lower():
            return tid
    return "T1059"


TECHNIQUE_NAMES: Dict[str, str] = {
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1105": "Ingress Tool Transfer",
    "T1560": "Archive Collected Data",
    "T1053": "Scheduled Task/Job",
    "T1098": "Account Manipulation",
    "T1046": "Network Service Discovery",
    "T1087": "Account Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1204": "User Execution",
    "T1071": "Application Layer Protocol",
    "T1041": "Exfiltration Over C2 Channel",
    "T1003": "OS Credential Dumping",
    "T1005": "Data from Local System",
    "T1190": "Exploit Public-Facing Application",
    "T1133": "External Remote Services",
    "T1562": "Impair Defenses",
    "T1027": "Obfuscated Files or Information",
    "T1505": "Server Software Component",
    "T1136": "Create Account",
    "T1021": "Remote Services",
    "T1570": "Lateral Tool Transfer",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1595": "Active Scanning",
    "T1580": "Container Administration",
    "T1610": "Deploy Container",
    "T1555": "Credentials from Password Stores",
    "T1529": "System Shutdown/Reboot",
    "T1078.001": "Default Accounts",
    "T1204.002": "User Execution: Malicious File",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1485": "Data Destruction",
}


def _technique_name(tid: str) -> str:
    return TECHNIQUE_NAMES.get(tid, tid)


def _extract_evidence(session: Dict[str, Any], intel: Dict[str, Any]) -> Dict[str, Any]:
    commands = session.get("commands_list") or []
    if isinstance(commands, str):
        try:
            commands = json.loads(commands)
        except Exception:
            commands = []

    credentials = session.get("credentials_captured") or []
    if isinstance(credentials, str):
        try:
            credentials = json.loads(credentials)
        except Exception:
            credentials = []

    urls = session.get("urls_accessed") or []
    if isinstance(urls, str):
        try:
            urls = json.loads(urls)
        except Exception:
            urls = []

    files = session.get("files_accessed") or []
    if isinstance(files, str):
        try:
            files = json.loads(files)
        except Exception:
            files = []

    queries = session.get("queries_executed") or []
    if isinstance(queries, str):
        try:
            queries = json.loads(queries)
        except Exception:
            queries = []

    tools = session.get("tools_detected") or []
    if isinstance(tools, str):
        try:
            tools = json.loads(tools)
        except Exception:
            tools = []

    iocs = intel.get("iocs", []) if isinstance(intel, dict) else []
    attack_chain = intel.get("attack_chain", {}) if isinstance(intel, dict) else {}
    mappings = (
        attack_chain.get("mappings", []) if isinstance(attack_chain, dict) else []
    )
    techniques = [
        {
            "id": m.get("technique_id", ""),
            "name": m.get("technique_name", ""),
            "tactic": m.get("tactic", ""),
        }
        for m in mappings
        if isinstance(m, dict) and m.get("technique_id")
    ]

    actions_raw = session.get("actions_compressed")
    actions: List[Dict[str, Any]] = []
    if actions_raw and isinstance(actions_raw, (bytes, bytearray)):
        try:
            actions = json.loads(gzip.decompress(actions_raw))
        except Exception:
            pass
    elif isinstance(actions_raw, str):
        try:
            raw_bytes = (
                actions_raw.encode("latin1")
                if not actions_raw.startswith("[")
                else actions_raw.encode()
            )
            actions = json.loads(gzip.decompress(raw_bytes))
        except Exception:
            try:
                actions = json.loads(actions_raw)
            except Exception:
                pass

    network_activity: List[Dict[str, Any]] = []
    processes: List[Dict[str, Any]] = []
    for action in actions[:100]:
        if isinstance(action, dict):
            atype = action.get("type", "")
            if "network" in atype or "connect" in atype or "dns" in atype:
                network_activity.append(
                    {
                        "type": atype,
                        "data": str(action.get("data", {}))[:200],
                        "timestamp": str(action.get("timestamp", ""))[:30],
                    }
                )
            if "process" in atype or "exec" in atype:
                processes.append(
                    {
                        "command": str(action.get("raw", ""))[:200]
                        or str(action.get("data", {}))[:200],
                        "timestamp": str(action.get("timestamp", ""))[:30],
                    }
                )

    narrative = intel.get("narrative", "") if isinstance(intel, dict) else ""
    if not narrative:
        narrative = _generate_fallback_narrative(
            session.get("honeypot", ""),
            session.get("src_ip", ""),
            intel.get("intents", []) if isinstance(intel, dict) else [],
            [m.get("technique_id", "") for m in mappings if isinstance(m, dict)][:5],
            tools,
            commands,
        )

    return {
        "commands": [{"text": str(c)[:500]} for c in commands[:50]],
        "files": [{"path": str(f)[:300]} for f in files[:20]],
        "urls": [{"url": str(u)[:500]} for u in urls[:20]],
        "credentials": [
            {
                "username": str(c.get("username", c.get("user", "")))[:100],
                "password": str(c.get("password", c.get("pass", "")))[:100],
            }
            for c in credentials[:20]
            if isinstance(c, dict)
        ],
        "queries": [{"query": str(q)[:500]} for q in queries[:20]],
        "processes": processes[:30],
        "network_activity": network_activity[:30],
        "tools_detected": [{"name": str(t)} for t in tools[:15]],
        "mitre_techniques": techniques[:20],
        "iocs": [
            {"type": str(i.get("ioc_type", "")), "value": str(i.get("value", ""))[:300]}
            for i in iocs[:30]
            if isinstance(i, dict)
        ],
        "ai_analysis": narrative,
        "intent_summary": [
            {"intent": str(i.get("intent", "")), "confidence": i.get("confidence", 0)}
            for i in intel.get("intents", [])[:5]
            if isinstance(i, dict)
        ]
        if isinstance(intel, dict)
        else [],
    }


# ── API Endpoints ──────────────────────────────────────────────────────


@router.get("/dossier/{ip}")
async def get_attacker_dossier(
    ip: str,
    pg=Depends(get_pg),
    redis=Depends(get_redis),
):
    if pg is None:
        raise HTTPException(503, "Database not available")

    cache_key = f"dossier:{ip}"

    async def _fetch():
        nonlocal ip, pg
        return await _build_dossier(ip, pg)

    return await cache_or_fetch(redis, cache_key, 60, _fetch)


async def _build_dossier(ip: str, pg):
    profile = await pg.fetchrow(
        "SELECT * FROM attacker_profiles WHERE ip = $1",
        ip,
    )
    if not profile:
        raise HTTPException(404, "Attacker not found")

    profile_dict = dict(profile)

    sessions = await pg.fetch(
        """SELECT session_id, honeypot, src_ip, start_time, end_time, severity,
                  action_count, command_count, credential_count, has_payloads,
                  tools_detected, tags, attack_type, attack_types, tool_name,
                  actions_compressed, commands_list,
                  credentials_captured, urls_accessed,
                  files_accessed, queries_executed,
                  intelligence_data, deception_data, campaign_cluster_id,
                  behaviour_data
           FROM session_replays
           WHERE src_ip = $1
           ORDER BY start_time DESC
           LIMIT 100""",
        ip,
    )

    events = await pg.fetch(
        """SELECT attack_type, severity, mitre_technique_id, mitre_technique_name,
                  mitre_tactic, COUNT(*) as cnt
           FROM attack_events
           WHERE src_ip = $1
           GROUP BY attack_type, severity, mitre_technique_id, mitre_technique_name, mitre_tactic
           ORDER BY cnt DESC
           LIMIT 50""",
        ip,
    )

    campaigns = await pg.fetch(
        """SELECT id, name, attacker_ips, start_time, end_time, severity,
                  session_count, honeypots_touched, techniques_used, tools_detected,
                  objectives, confidence, timeline
           FROM campaign_clusters
           WHERE attacker_ips::jsonb ? $1
           ORDER BY start_time DESC
           LIMIT 20""",
        ip,
    )

    correlations = await pg.fetch(
        """SELECT source_session_id, target_session_id, source_ip, target_ip,
                  correlation_type, confidence, similarity_scores
           FROM session_correlations
           WHERE source_ip = $1 OR target_ip = $1
           ORDER BY confidence DESC
           LIMIT 50""",
        ip,
    )

    session_list = [dict(s) for s in sessions]
    event_list = [dict(e) for e in events]
    campaign_list = [dict(c) for c in campaigns]
    correlation_list = [dict(c) for c in correlations]

    risk = _compute_risk_score(profile_dict)

    commands_set: Counter = Counter()
    all_tools: set = set()
    all_techniques: set = set()
    all_credentials: List[Dict[str, str]] = []
    all_payloads: List[str] = []
    all_iocs: List[str] = []
    timeline_entries: List[Dict[str, Any]] = []

    for s in session_list:
        cl = s.get("commands_list") or []
        if isinstance(cl, str):
            try:
                cl = json.loads(cl)
            except Exception:
                cl = []
        commands_set.update(c if isinstance(c, str) else str(c) for c in cl)

        td = s.get("tools_detected") or []
        if isinstance(td, str):
            try:
                td = json.loads(td)
            except Exception:
                td = []
        all_tools.update(t if isinstance(t, str) else str(t) for t in td)

        tch = s.get("techniques_used") or []
        if isinstance(tch, str):
            try:
                tch = json.loads(tch)
            except Exception:
                tch = []
        all_techniques.update(t if isinstance(t, str) else str(t) for t in tch)

        creds = s.get("credentials_captured") or []
        if isinstance(creds, str):
            try:
                creds = json.loads(creds)
            except Exception:
                creds = []
        for cred in creds if isinstance(creds, list) else []:
            if isinstance(cred, dict):
                all_credentials.append(
                    {
                        "username": str(cred.get("username", cred.get("user", "")))[
                            :80
                        ],
                        "password": str(cred.get("password", cred.get("pass", "")))[
                            :80
                        ],
                    }
                )
            elif isinstance(cred, str):
                all_credentials.append({"raw": cred[:160]})

        if s.get("has_payloads"):
            all_payloads.append(s["session_id"])

        intel_raw = s.get("intelligence_data") or {}
        intel = _parse_intel(intel_raw)
        iocs_list = intel.get("iocs", [])
        if isinstance(iocs_list, list):
            all_iocs.extend(
                str(i.get("value", ""))[:200] for i in iocs_list if isinstance(i, dict)
            )

        start = s.get("start_time")
        if start and hasattr(start, "isoformat"):
            timeline_entries.append(
                {
                    "timestamp": start.isoformat(),
                    "session_id": s["session_id"],
                    "honeypot": s.get("honeypot", ""),
                    "severity": s.get("severity", "info"),
                    "action_count": s.get("action_count", 0),
                }
            )

    timeline_entries.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    # Aggregate behavioural data across all sessions
    all_behaviours: Counter = Counter()
    all_phases: set = set()
    session_risks: list = []
    all_primary_behaviours: Counter = Counter()
    all_mitre_phases: set = set()

    for s in session_list:
        bd = s.get("behaviour_data")
        if isinstance(bd, str):
            try:
                bd = json.loads(bd)
            except Exception:
                bd = {}
        if isinstance(bd, dict) and bd.get("primary_behaviour"):
            pb = bd["primary_behaviour"]
            all_primary_behaviours[pb.get("label", "unknown")] += 1
            if pb.get("phase"):
                all_phases.add(pb["phase"])
            for sb in bd.get("secondary_behaviours", []):
                all_behaviours[sb.get("label", "unknown")] += 1
            for phase in bd.get("mitre_phases", []):
                all_mitre_phases.add(phase)
            risk = bd.get("risk", "info")
            if risk not in session_risks:
                session_risks.append(risk)

    top_commands = [
        {"command": cmd, "count": count} for cmd, count in commands_set.most_common(30)
    ]
    all_iocs_dedup = list(dict.fromkeys(all_iocs))

    behaviour_profile = None
    if all_primary_behaviours:
        most_common_behaviour = all_primary_behaviours.most_common(1)[0]
        behaviour_profile = {
            "primary_behaviour": most_common_behaviour[0],
            "behaviour_frequency": dict(all_primary_behaviours.most_common(5)),
            "secondary_behaviours": dict(all_behaviours.most_common(10)),
            "observed_phases": sorted(all_phases),
            "mitre_phases": sorted(all_mitre_phases),
            "overall_risk": max(session_risks) if session_risks else "info",
            "total_behavioural_sessions": len(all_primary_behaviours),
        }

    return {
        "ip": ip,
        "risk_score": risk,
        "reputation": {
            "score": profile_dict.get("reputation_score"),
            "level": profile_dict.get("reputation_level"),
            "is_tor": profile_dict.get("is_tor", False),
            "is_proxy": profile_dict.get("is_proxy", False),
            "is_scanner": profile_dict.get("is_scanner", False),
        },
        "identity": {
            "country": profile_dict.get("country")
            or next((s.get("country") for s in session_list if s.get("country")), None),
            "first_seen": profile_dict.get("first_seen").isoformat()
            if profile_dict.get("first_seen")
            and hasattr(profile_dict["first_seen"], "isoformat")
            else str(profile_dict.get("first_seen", "")),
            "last_seen": profile_dict.get("last_seen").isoformat()
            if profile_dict.get("last_seen")
            and hasattr(profile_dict["last_seen"], "isoformat")
            else str(profile_dict.get("last_seen", "")),
            "active_days": max(
                1,
                (profile_dict.get("last_seen") - profile_dict.get("first_seen")).days
                + 1,
            )
            if profile_dict.get("first_seen")
            and profile_dict.get("last_seen")
            and hasattr(profile_dict["last_seen"], "__sub__")
            else 1,
            "total_sessions": profile_dict.get("total_sessions", 0),
            "total_actions": profile_dict.get("total_actions", 0),
            "total_commands": profile_dict.get("total_commands", 0),
        },
        "threat_classification": risk.get("classification", "unknown"),
        "campaigns": [
            {
                "id": c.get("id"),
                "name": c.get("name", "Unnamed Campaign"),
                "severity": c.get("severity", "info"),
                "session_count": c.get("session_count", 0),
                "confidence": c.get("confidence", 0),
                "objectives": _safe_json(c.get("objectives")),
                "techniques_used": _safe_json(c.get("techniques_used")),
            }
            for c in campaign_list
        ],
        "mitre_coverage": [
            {
                "technique_id": e.get("mitre_technique_id") or "",
                "technique_name": e.get("mitre_technique_name") or "",
                "tactic": e.get("mitre_tactic") or "",
                "count": e.get("cnt", 0),
            }
            for e in event_list
            if e.get("mitre_technique_id")
        ],
        "unique_techniques": sorted(all_techniques),
        "tools_used": sorted(all_tools),
        "top_commands": top_commands,
        "credentials_attempted": all_credentials[:50],
        "payloads_downloaded": all_payloads,
        "iocs_discovered": all_iocs_dedup,
        "timeline": timeline_entries,
        "metric_definitions": {
            "reputation_score": {
                "description": "Weighted reputation score from 0-100 based on severity, anomaly, TOR/proxy/scanner flags, and campaign participation",
                "range": "0 (neutral) to 100 (critical)",
                "calculation": "Base severity weight × anomaly/flag multipliers, decayed by 0.95/day, capped at 100",
            },
            "confidence": {
                "description": "ML model confidence in the predicted attack classification",
                "range": "0.0 to 1.0",
                "calculation": "XGBoost softmax probability for the predicted class; per-class F1 scores range from 0.65 to 0.91",
            },
            "anomaly_score": {
                "description": "Isolation Forest anomaly score; higher values indicate more anomalous behavior",
                "range": "-0.5 (normal) to 1.0 (highly anomalous)",
                "threshold": "Scores > 0.2 are flagged as anomalous",
            },
            "severity": {
                "description": "Alert severity derived from attack type, confidence, and anomaly score",
                "levels": ["info", "low", "medium", "high", "critical"],
            },
        },
        "score_history": _safe_json(profile_dict.get("score_history", [])),
        "related_sessions": [
            {
                "session_id": s.get("session_id"),
                "honeypot": s.get("honeypot"),
                "start_time": s["start_time"].isoformat()
                if s.get("start_time") and hasattr(s["start_time"], "isoformat")
                else str(s.get("start_time", "")),
                "severity": s.get("severity", "info"),
                "action_count": s.get("action_count", 0),
                "command_count": s.get("command_count", 0),
                "has_intelligence": s.get("intelligence_data") is not None,
                "behaviour_primary": (
                    _safe_json(s.get("behaviour_data", {})).get("primary_behaviour", {}).get("label")
                    if s.get("behaviour_data") else None
                ),
                "behaviour_risk": (
                    _safe_json(s.get("behaviour_data", {})).get("risk")
                    if s.get("behaviour_data") else None
                ),
            }
            for s in session_list
        ],
        "behaviour_profile": behaviour_profile,
        "related_attackers": [
            {
                "ip": c.get("source_ip")
                if c.get("source_ip") != ip
                else c.get("target_ip"),
                "correlation_type": c.get("correlation_type"),
                "confidence": c.get("confidence"),
            }
            for c in correlation_list
        ],
    }


@router.get("/story/{session_id}")
async def get_attack_story(session_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, end_time, severity,
                  action_count, command_count, credential_count, has_payloads,
                  has_c2_beacon, tools_detected, commands_list, credentials_captured,
                  intelligence_data, actions_compressed
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    session = dict(row)
    intel = _parse_intel(session.get("intelligence_data"))
    story = _build_attack_story(session, intel)
    return story


@router.get("/timeline/{session_id}")
async def get_investigation_timeline(session_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, end_time,
                  actions_compressed, commands_list, intelligence_data
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    session = dict(row)
    intel = _parse_intel(session.get("intelligence_data"))
    timeline = _build_mitre_timeline(session, intel)

    return {
        "session_id": session_id,
        "honeypot": session.get("honeypot", ""),
        "src_ip": session.get("src_ip", ""),
        "start_time": session["start_time"].isoformat()
        if session.get("start_time") and hasattr(session["start_time"], "isoformat")
        else str(session.get("start_time", "")),
        "phases": timeline,
        "total_phases": len(timeline),
        "total_techniques": sum(p.get("technique_count", 0) for p in timeline),
    }


@router.get("/evidence/{session_id}")
async def get_session_evidence(session_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, end_time,
                  commands_list, urls_accessed, files_accessed, credentials_captured,
                  queries_executed, tools_detected, actions_compressed,
                  intelligence_data
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    session = dict(row)
    intel = _parse_intel(session.get("intelligence_data"))
    evidence = _extract_evidence(session, intel)

    return {
        "session_id": session_id,
        "honeypot": session.get("honeypot", ""),
        "src_ip": session.get("src_ip", ""),
        "start_time": session["start_time"].isoformat()
        if session.get("start_time") and hasattr(session["start_time"], "isoformat")
        else str(session.get("start_time", "")),
        **evidence,
    }


@router.get("/dossier/{ip}/summary")
async def get_attacker_summary(ip: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    profile = await pg.fetchrow(
        "SELECT * FROM attacker_profiles WHERE ip = $1",
        ip,
    )
    if not profile:
        raise HTTPException(404, "Attacker not found")

    profile_dict = dict(profile)
    risk = _compute_risk_score(profile_dict)

    sessions_count = profile_dict.get("total_sessions", 0)
    honeypots = profile_dict.get("unique_honeypots") or []
    if isinstance(honeypots, str):
        try:
            honeypots = json.loads(honeypots)
        except Exception:
            honeypots = []

    summary_parts = []
    summary_parts.append(
        f"Attacker {ip} is classified as {risk['classification']} risk (score: {risk['score']}/100)."
    )
    summary_parts.append(
        f"Active for {profile_dict.get('total_sessions', 0)} session(s) across {len(honeypots)} honeypot(s)."
    )
    summary_parts.append(
        f"Reputation level: {profile_dict.get('reputation_level', 'unknown')}."
    )
    if profile_dict.get("tools_detected"):
        tools = profile_dict["tools_detected"]
        if isinstance(tools, str):
            tools = json.loads(tools)
        if tools:
            summary_parts.append(f"Detected tools: {', '.join(tools[:5])}.")
    if profile_dict.get("techniques_used"):
        techs = profile_dict["techniques_used"]
        if isinstance(techs, str):
            techs = json.loads(techs)
        if techs:
            summary_parts.append(f"MITRE techniques observed: {', '.join(techs[:8])}.")

    signals_desc = []
    for s in risk.get("signals", []):
        signals_desc.append(s.replace("_", " ").title())

    return {
        "ip": ip,
        "summary": " ".join(summary_parts),
        "risk_score": risk,
        "signals": signals_desc,
        "honeypots_targeted": honeypots,
        "total_sessions": sessions_count,
        "reputation_level": profile_dict.get("reputation_level", "unknown"),
    }


@router.get("/graph/{ip}")
async def get_attacker_graph(ip: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    profile = await pg.fetchrow("SELECT * FROM attacker_profiles WHERE ip = $1", ip)
    if not profile:
        raise HTTPException(404, "Attacker not found")

    sessions = await pg.fetch(
        """SELECT session_id, honeypot, start_time, severity, action_count, command_count,
                  has_payloads, has_c2_beacon, tools_detected,
                  commands_list, credentials_captured, intelligence_data
           FROM session_replays
           WHERE src_ip = $1
           ORDER BY start_time DESC
           LIMIT 20""",
        ip,
    )

    campaigns = await pg.fetch(
        """SELECT id, name, severity, session_count, techniques_used, tools_detected
           FROM campaign_clusters
           WHERE attacker_ips::jsonb ? $1
           LIMIT 10""",
        ip,
    )

    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_ids: set = set()

    def add_node(nid: str, ntype: str, label: str, meta: Dict[str, Any] = None):
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append(
                {"id": nid, "type": ntype, "label": label, "metadata": meta or {}}
            )

    def add_edge(src: str, tgt: str, rel: str, meta: Dict[str, Any] = None):
        edges.append(
            {"source": src, "target": tgt, "relationship": rel, "metadata": meta or {}}
        )

    add_node(
        f"attacker:{ip}",
        "attacker",
        ip,
        {
            "total_sessions": profile.get("total_sessions", 0),
            "reputation_level": profile.get("reputation_level", ""),
        },
    )

    all_commands: set = set()
    all_techniques: set = set()
    all_iocs: set = set()
    protocols: set = set()

    for s in sessions:
        sd = dict(s)
        sid = sd["session_id"]
        add_node(
            f"session:{sid}",
            "session",
            sid[:12] + "...",
            {
                "honeypot": sd.get("honeypot", ""),
                "severity": sd.get("severity", "info"),
                "action_count": sd.get("action_count", 0),
            },
        )
        add_edge(f"attacker:{ip}", f"session:{sid}", "executed")

        if sd.get("honeypot"):
            protocols.add(sd["honeypot"])

        cmds = sd.get("commands_list") or []
        if isinstance(cmds, str):
            try:
                cmds = json.loads(cmds)
            except Exception:
                cmds = []
        for cmd in cmds[:8]:
            cid = f"cmd:{hash(str(cmd)) % 10**8}"
            if str(cmd) not in all_commands:
                all_commands.add(str(cmd))
                add_node(cid, "command", str(cmd)[:60], {"session_id": sid})
            add_edge(f"session:{sid}", cid, "ran")

        if sd.get("has_payloads"):
            pid = f"payload:{sid}"
            add_node(pid, "payload", f"Payload in {sid[:12]}...", {"session_id": sid})
            add_edge(f"session:{sid}", pid, "downloaded")

        tch = sd.get("techniques_used") or []
        if isinstance(tch, str):
            try:
                tch = json.loads(tch)
            except Exception:
                tch = []
        for t in tch[:6]:
            tid_str = f"mitre:{t}" if "T" in str(t) else f"tech:{t}"
            if str(t) not in all_techniques:
                all_techniques.add(str(t))
                add_node(tid_str, "mitre", str(t), {"session_id": sid})
            add_edge(f"session:{sid}", tid_str, "maps_to")

        intel = sd.get("intelligence_data") or {}
        if isinstance(intel, str):
            try:
                intel = json.loads(intel)
            except Exception:
                intel = {}
        for ioc in intel.get("iocs", []) if isinstance(intel, dict) else []:
            if isinstance(ioc, dict):
                ioc_val = str(ioc.get("value", ""))[:80]
                if ioc_val and ioc_val not in all_iocs:
                    all_iocs.add(ioc_val)
                    iid = f"ioc:{hash(ioc_val) % 10**8}"
                    add_node(
                        iid, "ioc", ioc_val, {"type": str(ioc.get("ioc_type", ""))}
                    )
                if ioc_val:
                    add_edge(
                        f"session:{sid}", f"ioc:{hash(ioc_val) % 10**8}", "indicates"
                    )

    for c in campaigns:
        cd = dict(c)
        cid_str = f"campaign:{cd['id']}"
        add_node(
            cid_str,
            "campaign",
            cd.get("name", "Campaign"),
            {
                "severity": cd.get("severity", ""),
                "session_count": cd.get("session_count", 0),
            },
        )
        add_edge(f"attacker:{ip}", cid_str, "part_of")

    for proto in protocols:
        protid = f"proto:{proto}"
        add_node(protid, "protocol", proto)
        add_edge(f"attacker:{ip}", protid, "uses")

    return {
        "nodes": nodes,
        "edges": edges,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
    }


@router.get("/attack-path/{session_id}")
async def get_attack_path(session_id: str, pg=Depends(get_pg)):
    if pg is None:
        raise HTTPException(503, "Database not available")

    row = await pg.fetchrow(
        """SELECT session_id, honeypot, src_ip, start_time, end_time, severity,
                  action_count, command_count, credential_count, has_payloads,
                  has_c2_beacon, tools_detected, commands_list, credentials_captured,
                  urls_accessed, files_accessed, intelligence_data, actions_compressed
           FROM session_replays
           WHERE session_id = $1""",
        session_id,
    )
    if not row:
        raise HTTPException(404, "Session not found")

    session = dict(row)
    intel = _parse_intel(session.get("intelligence_data"))
    actions_raw = session.get("actions_compressed")
    actions: List[Dict[str, Any]] = []
    if actions_raw and isinstance(actions_raw, (bytes, bytearray)):
        try:
            actions = json.loads(gzip.decompress(actions_raw))
        except Exception:
            actions = []
    elif isinstance(actions_raw, str):
        try:
            actions = json.loads(gzip.decompress(actions_raw.encode("latin1")))
        except Exception:
            try:
                actions = json.loads(actions_raw)
            except Exception:
                pass

    stages = [
        {"id": "internet", "label": "Internet", "icon": "🌐", "order": 0},
        {"id": "protocol", "label": "Protocol", "icon": "🔌", "order": 1},
        {"id": "authentication", "label": "Authentication", "icon": "🔑", "order": 2},
        {"id": "recon", "label": "Reconnaissance", "icon": "🔍", "order": 3},
        {"id": "execution", "label": "Execution", "icon": "⚡", "order": 4},
        {"id": "persistence", "label": "Persistence", "icon": "🔄", "order": 5},
        {"id": "exfiltration", "label": "Exfiltration", "icon": "📤", "order": 6},
    ]

    stage_events: Dict[str, List[Dict[str, Any]]] = {s["id"]: [] for s in stages}

    attack_chain = intel.get("attack_chain", {}) if isinstance(intel, dict) else {}
    mappings = (
        attack_chain.get("mappings", []) if isinstance(attack_chain, dict) else []
    )

    stage_events["internet"].append(
        {
            "label": f"Connection from {session.get('src_ip', 'unknown')}",
            "detail": f"Source IP: {session.get('src_ip')}",
            "timestamp": str(session.get("start_time", ""))[:19],
        }
    )
    stage_events["protocol"].append(
        {
            "label": f"Honeypot: {session.get('honeypot', 'unknown')}",
            "detail": f"Service type: {session.get('honeypot')}",
            "timestamp": str(session.get("start_time", ""))[:19],
        }
    )

    for action in actions[:50]:
        if isinstance(action, dict):
            atype = str(action.get("type", "")).lower()
            ts = str(action.get("timestamp", ""))[:19]
            raw = str(action.get("raw", "") or action.get("data", {}))[:200]
            entry = {"label": atype, "detail": raw, "timestamp": ts}

            if any(k in atype for k in ["login", "auth", "password"]):
                stage_events["authentication"].append(entry)
            elif any(
                k in atype for k in ["scan", "enum", "probe", "discover", "fingerprint"]
            ):
                stage_events["recon"].append(entry)
            elif any(
                k in atype for k in ["command", "shell", "exec", "download", "payload"]
            ):
                stage_events["execution"].append(entry)
            elif any(k in atype for k in ["cron", "persist", "ssh_key", "backdoor"]):
                stage_events["persistence"].append(entry)
            elif any(k in atype for k in ["exfil", "upload"]):
                stage_events["exfiltration"].append(entry)
            else:
                stage_events["execution"].append(entry)

    commands = session.get("commands_list") or []
    if isinstance(commands, str):
        try:
            commands = json.loads(commands)
        except Exception:
            commands = []

    for cmd in commands[:10]:
        stage_events["execution"].append(
            {"label": "command", "detail": str(cmd)[:200], "timestamp": ""}
        )

    creds = session.get("credentials_captured") or []
    if isinstance(creds, str):
        try:
            creds = json.loads(creds)
        except Exception:
            creds = []
    for cred in creds[:5] if isinstance(creds, list) else []:
        if isinstance(cred, dict):
            stage_events["authentication"].append(
                {
                    "label": "credential",
                    "detail": f"{cred.get('username','')}:{cred.get('password','')}",
                    "timestamp": "",
                }
            )

    for m in mappings:
        if isinstance(m, dict):
            tactic = (m.get("tactic") or "").lower()
            tid = m.get("technique_id", "")
            target = None
            for stage_id in ["recon", "execution", "persistence"]:
                if stage_id in tactic:
                    target = stage_id
                    break
            if not target and "credential" in tactic:
                target = "authentication"
            if not target and "exfil" in tactic:
                target = "exfiltration"
            if not target:
                target = "execution"
            stage_events[target].append(
                {"label": tid, "detail": m.get("technique_name", ""), "timestamp": ""}
            )

    paths = []
    for stage in stages:
        events = stage_events[stage["id"]]
        paths.append(
            {
                "stage_id": stage["id"],
                "label": stage["label"],
                "icon": stage["icon"],
                "order": stage["order"],
                "events": events,
                "event_count": len(events),
                "has_activity": len(events) > 0,
            }
        )

    return {
        "session_id": session_id,
        "honeypot": session.get("honeypot", ""),
        "src_ip": session.get("src_ip", ""),
        "severity": session.get("severity", "info"),
        "paths": paths,
        "total_stages": len(stages),
        "active_stages": sum(1 for p in paths if p["has_activity"]),
    }
