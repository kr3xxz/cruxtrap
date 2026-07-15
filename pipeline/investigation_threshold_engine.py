"""Investigation Threshold Engine — evaluates accumulated session evidence
and decides whether an investigation is warranted.

Replaces the old per-event severity → alert model with evidence-based
investigation levels:

  Level 0 — Noise       (score < 3)  — health checks, TCP SYN, keep-alives
  Level 1 — Reconnaissance (3-12)    — masscan, nmap, gobuster (live feed only)
  Level 2 — Interaction    (12-35)   — successful login, auth, directory listing
  Level 3 — Investigation  (35-70)   — interactive shell, commands, file collection
  Level 4 — Incident       (70+)     — persistence, privesc, exfiltration, multi-stage

Calibrated to avoid double-counting overlapping evidence (e.g. command count
and interaction depth both reflect the same activity).
"""

import json
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger("pipeline.investigation_threshold_engine")

LEVEL_ORDER = {"noise": 0, "reconnaissance": 1, "interaction": 2, "investigation": 3, "incident": 4}
LEVEL_LABELS = {
    "noise": "Noise",
    "reconnaissance": "Reconnaissance",
    "interaction": "Interaction",
    "investigation": "Investigation",
    "incident": "Incident",
}

BEHAVIOR_PRIORITY = {
    "exfiltration": 25,
    "c2_beaconing": 25,
    "data_exfiltration": 25,
    "persistence": 20,
    "privilege_escalation": 20,
    "lateral_movement": 20,
    "payload_delivery": 20,
    "defense_evasion": 15,
    "shell_execution": 15,
    "sql_execution": 15,
    "credential_capture": 12,
    "exploit": 12,
    "interactive_login": 10,
    "script_execution": 10,
    "file_upload": 10,
    "command_execution": 8,
    "brute_force": 8,
    "password_guessing": 6,
    "file_download": 6,
    "file_access": 6,
    "directory_enumeration": 4,
    "environment_discovery": 3,
    "reconnaissance": 2,
    "port_scanning": 1,
}


class InvestigationThresholdEngine:
    """Evaluates accumulated session evidence and determines investigation level.

    Uses a multi-factor scoring model calibrated so that overlapping evidence
    (e.g. many commands → many actions → many behaviors) does not artificially
    inflate the score. Every decision is explainable.
    """

    def __init__(self):
        self._weights = {
            "login_success": 10,
            "credential_attempts": 1.5,
            "commands_executed": 2,
            "command_diversity": 1.5,
            "file_downloads": 4,
            "file_uploads": 6,
            "directories_visited": 1.5,
            "behavior_evidence": 6,       # base per-behavior contribution
            "behavior_diversity": 3,      # per additional behavior beyond first
            "mitre_coverage": 4,
            "tool_diversity": 4,
            "session_duration_seconds": 0.02,
            "anomaly_score": 6,
            "confidence": 0.15,
            "interaction_depth": 0.4,
            "payload_detected": 15,
            "c2_detected": 20,
            "exploit_detected": 12,
            "data_exfil_detected": 20,
            "persistence_detected": 15,
            "privesc_detected": 15,
        }

        self._thresholds = {
            "incident": 70,
            "investigation": 35,
            "interaction": 12,
            "reconnaissance": 3,
        }

    def evaluate(
        self,
        session: Dict[str, Any],
    ) -> Dict[str, Any]:
        score, factors = self._calculate_score(session)
        level = self._score_to_level(score)
        primary_behavior = self._determine_primary_behavior(session)
        risk = self._score_to_risk(score)
        confidence = self._calculate_confidence(score, session)

        return {
            "level": level,
            "level_label": LEVEL_LABELS.get(level, "Noise"),
            "level_score": LEVEL_ORDER.get(level, 0),
            "score": score,
            "risk": risk,
            "confidence": round(confidence, 1),
            "primary_behavior": primary_behavior,
            "observed_behaviors": session.get("observed_behaviors", []),
            "commands_executed": session.get("command_count", 0),
            "credentials_captured": session.get("credential_count", 0),
            "file_transfers": session.get("file_transfers", 0),
            "directories_visited": len(session.get("directories_visited", [])),
            "interaction_depth": session.get("action_count", 0),
            "behavior_diversity": len(session.get("observed_behaviors", [])),
            "mitre_coverage": len(session.get("mitre_phases", [])),
            "tool_diversity": len(session.get("tools_detected", [])),
            "session_duration": session.get("duration", 0),
            "evidence_count": session.get("action_count", 0),
            "anomaly_score": session.get("anomaly_score", 0.0),
            "threat_summary": self._generate_threat_summary(level, primary_behavior, session),
            "explainability": {
                "why_level": self._explain_level(level, score, factors),
                "key_factors": self._summarize_factors(factors),
                "score_breakdown": factors,
                "level_threshold": self._thresholds.get(level, 0),
                "score_vs_threshold": f"{score}/{self._thresholds.get(level, 0)}",
            },
            "evidence_summary": self._build_evidence_summary(session),
        }

    def _calculate_score(self, session: Dict[str, Any]) -> tuple:
        factors = []
        score = 0.0
        w = self._weights

        login_success = session.get("login_success", False)
        credential_count = session.get("credential_count", 0)
        command_count = session.get("command_count", 0)
        action_count = session.get("action_count", 0)
        behaviors = session.get("observed_behaviors", [])
        mitre_phases = session.get("mitre_phases", [])
        tools = session.get("tools_detected", [])
        duration = session.get("duration", 0)
        anomaly = session.get("anomaly_score", 0.0)
        confidence = session.get("confidence", 0.0)
        directories = session.get("directories_visited", [])
        file_downloads = session.get("file_downloads", 0)
        file_uploads = session.get("file_uploads", 0)
        has_payloads = session.get("has_payloads", False)
        has_c2 = session.get("has_c2_beacon", False)
        has_exploit = session.get("has_exploit", False)
        has_exfil = session.get("has_data_exfil", False)
        has_persistence = session.get("has_persistence", False)
        has_privesc = session.get("has_privesc", False)

        if login_success:
            score += w["login_success"]
            factors.append({"factor": "login_success", "weight": w["login_success"], "reason": "Successful authentication"})

        cred_score = min(credential_count * w["credential_attempts"], 12)
        if cred_score > 0:
            score += cred_score
            factors.append({"factor": "credential_attempts", "weight": cred_score, "reason": f"{credential_count} credential attempt(s)"})

        if command_count > 0:
            cmd_score = min(command_count * w["commands_executed"], 18)
            score += cmd_score
            factors.append({"factor": "commands_executed", "weight": cmd_score, "reason": f"{command_count} command(s) executed"})

            cmd_list = session.get("commands_list", [])
            if isinstance(cmd_list, int):
                cmd_diversity = cmd_list
            else:
                cmd_diversity = len(set(cmd_list)) if isinstance(cmd_list, list) else 0
            if cmd_diversity > 1:
                div_score = min((cmd_diversity - 1) * w["command_diversity"], 8)
                score += div_score
                factors.append({"factor": "command_diversity", "weight": div_score, "reason": f"{cmd_diversity} unique command(s)"})

        if file_downloads > 0:
            dl_score = min(file_downloads * w["file_downloads"], 14)
            score += dl_score
            factors.append({"factor": "file_downloads", "weight": dl_score, "reason": f"{file_downloads} file download(s)"})

        if file_uploads > 0:
            ul_score = min(file_uploads * w["file_uploads"], 16)
            score += ul_score
            factors.append({"factor": "file_uploads", "weight": ul_score, "reason": f"{file_uploads} file upload(s)"})

        dir_count = len(directories)
        if dir_count > 1:
            dir_score = min((dir_count - 1) * w["directories_visited"], 8)
            score += dir_score
            factors.append({"factor": "directory_exploration", "weight": dir_score, "reason": f"{dir_count} director(ies) visited"})

        if behaviors:
            beh_score = sum(min(BEHAVIOR_PRIORITY.get(b, 4), w["behavior_evidence"]) for b in behaviors)
            cap_min = min(len(behaviors) * 3, 15)
            beh_score = min(beh_score, max(cap_min, 8))
            score += beh_score
            factors.append({"factor": "behavior_evidence", "weight": beh_score, "reason": f"{len(behaviors)} behavior(s): {', '.join(behaviors[:4])}"})

        beh_div = len(behaviors)
        if beh_div > 1:
            bd_score = min((beh_div - 1) * w["behavior_diversity"], 12)
            score += bd_score
            factors.append({"factor": "behavior_diversity", "weight": bd_score, "reason": f"{beh_div} distinct behavior type(s)"})

        mitre_count = len(mitre_phases)
        if mitre_count > 1:
            mt_score = min((mitre_count - 1) * w["mitre_coverage"], 10)
            score += mt_score
            factors.append({"factor": "mitre_coverage", "weight": mt_score, "reason": f"{mitre_count} MITRE phase(s): {', '.join(mitre_phases[:4])}"})

        tool_count = len(tools)
        if tool_count > 0:
            tl_score = min(tool_count * w["tool_diversity"], 10)
            score += tl_score
            factors.append({"factor": "tool_diversity", "weight": tl_score, "reason": f"{tool_count} tool(s): {', '.join(tools[:3])}"})

        if duration > 10:
            dur_score = min(duration * w["session_duration_seconds"], 4)
            score += dur_score
            factors.append({"factor": "session_duration", "weight": round(dur_score, 1), "reason": f"session duration {duration:.0f}s"})

        if action_count > 0:
            ia_score = min(action_count * w["interaction_depth"], 12)
            score += ia_score
            factors.append({"factor": "interaction_depth", "weight": ia_score, "reason": f"{action_count} action(s)"})

        if anomaly > 0.7:
            an_score = min(anomaly * w["anomaly_score"], 10)
            score += an_score
            factors.append({"factor": "anomaly_score", "weight": round(an_score, 1), "reason": f"anomaly score {anomaly:.2f}"})

        if confidence > 0.6:
            cf_score = min(confidence * w["confidence"], 8)
            score += cf_score
            factors.append({"factor": "confidence", "weight": round(cf_score, 1), "reason": f"classification confidence {confidence:.2f}"})

        if has_payloads:
            score += w["payload_detected"]
            factors.append({"factor": "payload_detected", "weight": w["payload_detected"], "reason": "Payload delivery detected"})
        if has_c2:
            score += w["c2_detected"]
            factors.append({"factor": "c2_beaconing", "weight": w["c2_detected"], "reason": "C2 beaconing detected"})
        if has_exploit:
            score += w["exploit_detected"]
            factors.append({"factor": "exploit_detected", "weight": w["exploit_detected"], "reason": "Exploit attempt detected"})
        if has_exfil:
            score += w["data_exfil_detected"]
            factors.append({"factor": "data_exfiltration", "weight": w["data_exfil_detected"], "reason": "Data exfiltration detected"})
        if has_persistence:
            score += w["persistence_detected"]
            factors.append({"factor": "persistence_detected", "weight": w["persistence_detected"], "reason": "Persistence mechanism detected"})
        if has_privesc:
            score += w["privesc_detected"]
            factors.append({"factor": "privilege_escalation", "weight": w["privesc_detected"], "reason": "Privilege escalation detected"})

        return round(min(score, 100), 1), factors

    def _score_to_level(self, score: float) -> str:
        if score >= self._thresholds["incident"]:
            return "incident"
        if score >= self._thresholds["investigation"]:
            return "investigation"
        if score >= self._thresholds["interaction"]:
            return "interaction"
        if score >= self._thresholds["reconnaissance"]:
            return "reconnaissance"
        return "noise"

    def _score_to_risk(self, score: float) -> str:
        if score >= 80:
            return "critical"
        if score >= 55:
            return "high"
        if score >= 35:
            return "medium"
        if score >= 15:
            return "low"
        return "info"

    def _calculate_confidence(self, score: float, session: Dict[str, Any]) -> float:
        base = min(score * 0.7, 50)
        action_bonus = min(session.get("action_count", 0) * 1.5, 12)
        beh_bonus = len(session.get("observed_behaviors", [])) * 4
        mitre_bonus = len(session.get("mitre_phases", [])) * 3
        tool_bonus = len(session.get("tools_detected", [])) * 3
        raw = base + action_bonus + beh_bonus + mitre_bonus + tool_bonus
        return min(raw, 100)

    def _determine_primary_behavior(self, session: Dict[str, Any]) -> Optional[str]:
        behaviors = session.get("observed_behaviors", [])
        if not behaviors:
            return None
        lower_priority = {"interactive_login", "password_guessing", "port_scanning", "reconnaissance"}
        filtered = [b for b in behaviors if b not in lower_priority]
        if not filtered:
            filtered = behaviors
        scored = [(BEHAVIOR_PRIORITY.get(b, 0), b) for b in filtered]
        scored.sort(reverse=True)
        return scored[0][1]

    def _generate_threat_summary(self, level: str, primary_behavior: Optional[str], session: Dict[str, Any]) -> str:
        if level == "noise":
            return "Session classified as noise — insufficient evidence of malicious activity."
        if level == "reconnaissance":
            return f"Reconnaissance activity detected: {session.get('action_count', 0)} probe(s) from {session.get('src_ip', 'unknown')}."
        if level == "interaction":
            beh = primary_behavior or "unknown"
            return f"Attacker interaction detected: {beh} — session warrants review. {session.get('action_count', 0)} actions observed."
        if level == "investigation":
            beh = primary_behavior or "unknown"
            return (f"Investigation opened: attacker engaged in {beh} with "
                    f"{session.get('command_count', 0)} command(s), "
                    f"{session.get('file_transfers', 0)} file transfer(s), "
                    f"{session.get('credential_count', 0)} credential attempt(s).")
        if level == "incident":
            beh = primary_behavior or "unknown"
            return (f"INCIDENT: {beh} — immediate review required. "
                    f"{session.get('action_count', 0)} actions, "
                    f"{session.get('credential_count', 0)} credential attempts, "
                    f"{session.get('file_transfers', 0)} file operations, "
                    f"{len(session.get('mitre_phases', []))} MITRE phases.")
        return "Session activity detected."

    def _explain_level(self, level: str, score: float, factors: List[Dict]) -> str:
        threshold = self._thresholds.get(level, 0)
        top = sorted(factors, key=lambda f: f["weight"], reverse=True)[:3]
        top_str = "; ".join(f"{f['factor']}: +{f['weight']}" for f in top)
        return (
            f"Investigation level '{level}' (threshold {threshold}, achieved score {score}). "
            f"Top contributing factors: {top_str}."
        )

    @staticmethod
    def _summarize_factors(factors: List[Dict]) -> List[str]:
        return [f"{f['factor']} (score +{f['weight']})" for f in sorted(factors, key=lambda f: f["weight"], reverse=True)]

    @staticmethod
    def _build_evidence_summary(session: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "actions": session.get("action_count", 0),
            "commands": session.get("command_count", 0),
            "credentials": session.get("credential_count", 0),
            "file_transfers": session.get("file_transfers", 0),
            "behaviors": session.get("observed_behaviors", []),
            "mitre_phases": session.get("mitre_phases", []),
            "tools": session.get("tools_detected", []),
            "directories_visited": session.get("directories_visited", []),
            "login_success": session.get("login_success", False),
            "duration_seconds": session.get("duration", 0),
        }
