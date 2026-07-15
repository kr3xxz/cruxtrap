"""Behavior Evolution Engine — continuous, stateful attacker behavior analysis.

Replaces event-centric single-label classification with a session-aware
behavior engine that evolves its assessment as evidence accumulates.

Architecture:
  Event → SessionStateManager (update state)
       → BehaviorAggregator (compute behavioral metrics)
       → BehaviorStageDetector (determine stage from evidence)
       → ConfidenceEvolver (evidence-weighted confidence)
       → BehaviorEvolutionEngine (orchestrate + return result)

Output includes: behavior_stage, confidence, probability_distribution,
evidence_chain, top_features, predicted_next_stage, session_summary.
"""

import json
import logging
import math
import re
import time
import uuid
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple, Any

logger = logging.getLogger("ml.behavior")


# =========================================================================
# Behavior Stage Definitions
# =========================================================================

BEHAVIOR_STAGES = [
    "unknown",
    "reconnaissance",
    "service_enumeration",
    "credential_access",
    "interactive_login",
    "interactive_intrusion",
    "discovery",
    "privilege_escalation",
    "collection",
    "data_access",
    "data_exfiltration",
    "persistence",
    "defense_evasion",
    "command_and_control",
    "botnet_beacon",
    "malware_delivery",
    "malware_execution",
    "impact",
    "ransomware_activity",
    "suspicious_automation",
    "low_confidence_scanner",
    "human_operator",
]

STAGE_SEVERITY = {
    "unknown": "info",
    "reconnaissance": "low",
    "service_enumeration": "low",
    "credential_access": "high",
    "interactive_login": "high",
    "interactive_intrusion": "critical",
    "discovery": "medium",
    "privilege_escalation": "critical",
    "collection": "high",
    "data_access": "critical",
    "data_exfiltration": "critical",
    "persistence": "critical",
    "defense_evasion": "high",
    "command_and_control": "critical",
    "botnet_beacon": "critical",
    "malware_delivery": "critical",
    "malware_execution": "critical",
    "impact": "critical",
    "ransomware_activity": "critical",
    "suspicious_automation": "medium",
    "low_confidence_scanner": "low",
    "human_operator": "high",
}

STAGE_MITRE_MAP = {
    "reconnaissance": {"tactics": ["Reconnaissance"], "techniques": ["T1595", "T1046"]},
    "service_enumeration": {"tactics": ["Reconnaissance"], "techniques": ["T1595", "T1046"]},
    "credential_access": {"tactics": ["Credential Access"], "techniques": ["T1110", "T1078"]},
    "interactive_login": {"tactics": ["Initial Access"], "techniques": ["T1078"]},
    "interactive_intrusion": {"tactics": ["Execution"], "techniques": ["T1059"]},
    "discovery": {"tactics": ["Discovery"], "techniques": ["T1087", "T1083", "T1046"]},
    "privilege_escalation": {"tactics": ["Privilege Escalation"], "techniques": ["T1068"]},
    "collection": {"tactics": ["Collection"], "techniques": ["T1005", "T1039"]},
    "data_access": {"tactics": ["Collection"], "techniques": ["T1005"]},
    "data_exfiltration": {"tactics": ["Exfiltration"], "techniques": ["T1048", "T1567"]},
    "persistence": {"tactics": ["Persistence"], "techniques": ["T1098", "T1053"]},
    "defense_evasion": {"tactics": ["Defense Evasion"], "techniques": ["T1070", "T1564"]},
    "command_and_control": {"tactics": ["Command and Control"], "techniques": ["T1071"]},
    "botnet_beacon": {"tactics": ["Command and Control"], "techniques": ["T1071"]},
    "malware_delivery": {"tactics": ["Execution"], "techniques": ["T1204", "T1105"]},
    "malware_execution": {"tactics": ["Execution"], "techniques": ["T1204"]},
    "impact": {"tactics": ["Impact"], "techniques": ["T1485", "T1496"]},
    "ransomware_activity": {"tactics": ["Impact"], "techniques": ["T1486"]},
    "suspicious_automation": {"tactics": ["Execution"], "techniques": ["T1059"]},
    "low_confidence_scanner": {"tactics": ["Reconnaissance"], "techniques": ["T1046"]},
    "human_operator": {"tactics": ["Execution"], "techniques": ["T1059"]},
}

STAGE_TO_ATTACK_TYPE = {
    "reconnaissance": "port_scan",
    "service_enumeration": "vulnerability_scan",
    "credential_access": "brute_force",
    "interactive_login": "credential_stuffing",
    "interactive_intrusion": "exploitation",
    "discovery": "vulnerability_scan",
    "privilege_escalation": "exploitation",
    "collection": "data_exfiltration",
    "data_access": "data_exfiltration",
    "data_exfiltration": "data_exfiltration",
    "persistence": "ransomware_probe",
    "defense_evasion": "ransomware_probe",
    "command_and_control": "botnet_beacon",
    "botnet_beacon": "botnet_beacon",
    "malware_delivery": "ransomware_probe",
    "malware_execution": "ransomware_probe",
    "impact": "ransomware_probe",
    "ransomware_activity": "ransomware_probe",
    "suspicious_automation": "scanning",
    "low_confidence_scanner": "scanning",
    "human_operator": "exploitation",
}

DANGEROUS_COMMANDS = {
    "wget", "curl", "nc", "ncat", "netcat", "bash", "sh", "python", "perl",
    "ruby", "php", "lua", "powershell", "cmd", "msfvenom", "msfconsole",
    "chmod", "chown", "mkfifo", "mknod", "socat", "openssl",
}

RECON_COMMANDS = {
    "ls", "dir", "find", "locate", "cat", "head", "tail", "less", "more",
    "id", "whoami", "uname", "hostname", "ifconfig", "ip", "netstat",
    "ss", "ps", "top", "df", "du", "mount", "lsof", "env", "set",
    "pwd", "echo", "which", "type", "getenforce", "sestatus",
}

DOWNLOAD_INDICATORS = {"wget", "curl", "fetch", "scp", "rsync", "certutil", "bitsadmin"}
PERSISTENCE_INDICATORS = {"cron", "at", "systemd", "chkconfig", "update-rc.d", "rc.local", "authorized_keys", ".ssh", "sshd_config"}
PRIVESC_INDICATORS = {"sudo", "su", "chmod u+s", "cap_setuid", "exploit", "cve-", "pwnkit", "dirtypipe"}
EXFIL_INDICATORS = {"scp", "rsync", "nc", "curl", "wget", "ftp", "smtp", "mail"}
C2_INDICATORS = {"curl", "wget", "nc", "ncat", "socat", "dns", "http", "https", "tcp", "udp"}
DEFENSE_EVASION_INDICATORS = {"history -c", "rm -rf", "unset", "shred", "wipe", "log", "clear_logs"}


def _calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob if p > 0)


# =========================================================================
# Session State
# =========================================================================

@dataclass
class SessionState:
    """Continuously updated state for a single attacker session."""
    session_id: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    honeypot: str = ""
    start_time: Optional[datetime] = None
    last_event_time: Optional[datetime] = None

    connection_count: int = 0
    failed_login_count: int = 0
    successful_login: bool = False
    command_count: int = 0
    keystroke_count: int = 0

    directories_visited: Set[str] = field(default_factory=set)
    files_accessed: Set[str] = field(default_factory=set)
    files_uploaded: List[str] = field(default_factory=list)
    files_downloaded: List[str] = field(default_factory=list)
    credentials_used: List[Dict[str, str]] = field(default_factory=list)
    urls_requested: List[str] = field(default_factory=list)
    queries_executed: List[str] = field(default_factory=list)

    commands_run: List[str] = field(default_factory=list)
    unique_commands: Set[str] = field(default_factory=set)
    tool_usage: Dict[str, int] = field(default_factory=lambda: defaultdict(int))

    payload_downloads: int = 0
    payload_uploads: int = 0
    lateral_movement_attempts: int = 0
    persistence_attempts: int = 0
    privesc_attempts: int = 0
    malware_execution: bool = False
    c2_tool_downloaded: bool = False
    c2_beacon_observed: bool = False
    c2_interval_consistency: float = 0.0
    last_c2_timestamp: Optional[datetime] = None
    c2_event_count: int = 0
    c2_intervals: List[float] = field(default_factory=list)

    session_duration: float = 0.0
    idle_time: float = 0.0
    event_count: int = 0

    sequence_history: List[str] = field(default_factory=list)
    event_timestamps: List[datetime] = field(default_factory=list)
    mitre_techniques_observed: Set[str] = field(default_factory=set)
    mitre_tactics_observed: Set[str] = field(default_factory=set)

    risk_score: float = 0.0
    current_confidence: float = 0.0
    behavior_stage: str = "unknown"
    stage_history: List[Dict[str, Any]] = field(default_factory=list)
    prediction_timeline: List[Dict[str, Any]] = field(default_factory=list)
    entropy_score: float = 0.0
    automation_score: float = 1.0
    command_entropies: List[float] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = {}
        for k, v in self.__dict__.items():
            if isinstance(v, (set, list)):
                d[k] = list(v) if isinstance(v, set) else v
            elif isinstance(v, datetime):
                d[k] = v.isoformat() if v else None
            elif isinstance(v, defaultdict):
                d[k] = dict(v)
            else:
                d[k] = v
        if "event_timestamps" in d:
            d["event_timestamps"] = [t.isoformat() for t in self.event_timestamps] if self.event_timestamps else []
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SessionState":
        state = cls()
        for k, v in d.items():
            if hasattr(state, k):
                if k in ("directories_visited", "files_accessed", "unique_commands",
                         "mitre_techniques_observed", "mitre_tactics_observed"):
                    setattr(state, k, set(v) if v else set())
                elif k in ("start_time", "last_event_time"):
                    setattr(state, k, datetime.fromisoformat(v) if v else None)
                elif k == "event_timestamps":
                    setattr(state, k, [datetime.fromisoformat(t) for t in v] if v else [])
                elif k == "last_c2_timestamp":
                    setattr(state, k, datetime.fromisoformat(v) if v else None)
                elif k in ("tool_usage",):
                    setattr(state, k, defaultdict(int, v) if v else defaultdict(int))
                elif k == "commands_run":
                    setattr(state, k, list(v) if v else [])
                else:
                    setattr(state, k, v)
        return state


# =========================================================================
# Session State Manager
# =========================================================================

class SessionStateManager:
    """Manages in-memory session state with periodic persistence.

    Maintains a dict of session_id → SessionState, updated on each event.
    Includes periodic cleanup of stale sessions.
    """

    def __init__(self, max_sessions: int = 10000, session_timeout: int = 3600):
        self._sessions: Dict[str, SessionState] = {}
        self._max_sessions = max_sessions
        self._session_timeout = session_timeout

    def get_or_create(self, session_id: str, event: Dict[str, Any]) -> SessionState:
        if session_id in self._sessions:
            return self._sessions[session_id]

        event_ts = event.get("timestamp", "")
        if event_ts:
            try:
                now = datetime.fromisoformat(event_ts) if isinstance(event_ts, str) else event_ts
            except (ValueError, TypeError):
                now = datetime.now(timezone.utc)
        else:
            now = datetime.now(timezone.utc)
        state = SessionState(
            session_id=session_id,
            src_ip=event.get("src_ip", ""),
            dst_ip=event.get("dst_ip", ""),
            honeypot=event.get("honeypot", ""),
            start_time=now,
            last_event_time=now,
        )
        self._sessions[session_id] = state
        self._evict_if_needed()
        return state

    def get(self, session_id: str) -> Optional[SessionState]:
        return self._sessions.get(session_id)

    def update(self, session_id: str, event: Dict[str, Any]) -> SessionState:
        state = self.get_or_create(session_id, event)
        # Use event timestamp if available, otherwise current time
        event_ts = event.get("timestamp", "")
        if event_ts:
            try:
                now = datetime.fromisoformat(event_ts) if isinstance(event_ts, str) else event_ts
            except (ValueError, TypeError):
                now = datetime.now(timezone.utc)
        else:
            now = datetime.now(timezone.utc)

        event_type = event.get("event_type", "")
        data = event.get("data", {})
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except (json.JSONDecodeError, TypeError):
                data = {}

        # Incremental state updates
        state.event_count += 1
        state.sequence_history.append(event_type)

        if state.last_event_time:
            interval = (now - state.last_event_time).total_seconds()
            if interval > 30:
                state.idle_time += interval
        state.last_event_time = now

        if state.start_time:
            state.session_duration = (now - state.start_time).total_seconds()

        # Connection tracking
        if any(t in event_type for t in ("connect", "connection", "new", "open")):
            state.connection_count += 1

        # Login tracking
        if any(t in event_type for t in ("login", "auth")):
            if any(f in event_type for f in ("failed", "failure", "error")):
                state.failed_login_count += 1
            elif any(s in event_type for s in ("success", "authenticated")):
                state.successful_login = True
            username = data.get("username", data.get("user", ""))
            password = data.get("password", data.get("pass", ""))
            if username or password:
                state.credentials_used.append({"username": str(username), "password": str(password)})

        # Command tracking
        command = data.get("command", "")
        if command:
            cmd_parts = command.strip().split()
            base_cmd = cmd_parts[0].lower() if cmd_parts else ""
            state.command_count += 1
            state.commands_run.append(command)
            state.unique_commands.add(base_cmd)
            state.command_entropies.append(_calc_entropy(command))

            if base_cmd in DANGEROUS_COMMANDS:
                state.tool_usage["dangerous_command"] += 1
            if base_cmd in RECON_COMMANDS:
                state.tool_usage["recon_command"] += 1
            if base_cmd in DOWNLOAD_INDICATORS:
                state.payload_downloads += 1
                state.tool_usage["file_download"] += 1

            # Track tool downloads (curl/wget to URLs) — NOT C2 beacon
            if base_cmd in ("curl", "wget", "nc", "ncat", "socat"):
                for part in cmd_parts[1:]:
                    if part.startswith(("http://", "https://", "tcp://", "udp://")):
                        state.c2_tool_downloaded = True
                        state.tool_usage["tool_download"] += 1
                        break

            # Real C2 beacon detection — requires periodic callbacks over time
            if base_cmd in ("curl", "wget", "nc", "ncat", "socat", "dns", "ping"):
                has_remote_target = any(
                    ":" in p or p.startswith(("http", "https", "tcp", "udp", "dns"))
                    for p in cmd_parts[1:]
                ) or base_cmd in ("ping", "dns")
                if has_remote_target:
                    state.c2_event_count += 1
                    if state.last_c2_timestamp:
                        interval = (now - state.last_c2_timestamp).total_seconds()
                        if 0.5 <= interval <= 3600:
                            state.c2_intervals.append(interval)
                    state.last_c2_timestamp = now
                    if state.c2_event_count >= 4 and len(state.c2_intervals) >= 3:
                        mean_interval = sum(state.c2_intervals) / len(state.c2_intervals)
                        variance = sum((i - mean_interval) ** 2 for i in state.c2_intervals) / len(state.c2_intervals)
                        state.c2_interval_consistency = 1.0 - min(variance / max(mean_interval, 0.1), 1.0)
                        if state.c2_interval_consistency > 0.7 and state.c2_event_count >= 6:
                            state.c2_beacon_observed = True
                            state.tool_usage["c2_beacon"] += 1

            # Persistence detection
            if any(ind in command.lower() for ind in PERSISTENCE_INDICATORS):
                state.persistence_attempts += 1
                state.tool_usage["persistence"] += 1

            # Privilege escalation detection
            if any(ind in command.lower() for ind in PRIVESC_INDICATORS):
                state.privesc_attempts += 1
                state.tool_usage["privesc"] += 1

            # Exfiltration detection
            if any(ind in command.lower() for ind in EXFIL_INDICATORS) and len(cmd_parts) > 1:
                has_remote = any(":" in p for p in cmd_parts[1:])
                if has_remote:
                    state.tool_usage["exfiltration"] += 1

            # Malware execution
            if base_cmd in ("python", "perl", "ruby", "php", "bash", "sh", "powershell", "msfvenom"):
                full_cmd = command.lower()
                if any(kw in full_cmd for kw in ("http", "download", "payload", "shell", "reverse", "bind", "exec", "eval")):
                    state.malware_execution = True
                    state.tool_usage["malware_execution"] += 1

        # File operations
        if any(t in event_type for t in ("file_upload", "file_put", "stor")):
            fname = data.get("filename", data.get("path", data.get("name", "")))
            if fname:
                state.files_uploaded.append(str(fname))
                state.payload_uploads += 1
        if any(t in event_type for t in ("file_download", "file_get", "retr")):
            fname = data.get("filename", data.get("path", data.get("name", "")))
            if fname:
                state.files_downloaded.append(str(fname))

        # File access
        if any(t in event_type for t in ("file_access", "open", "read", "cat", "view")):
            fname = data.get("filename", data.get("path", data.get("name", "")))
            if fname:
                state.files_accessed.add(str(fname))

        # Directory access
        path = data.get("path", data.get("dir", data.get("directory", "")))
        if path:
            state.directories_visited.add(str(path))

        # URL tracking
        url = data.get("url", data.get("uri", ""))
        if url:
            state.urls_requested.append(str(url))

        # Query tracking
        query = data.get("query", data.get("sql", ""))
        if query:
            state.queries_executed.append(str(query))

        # MITRE tracking
        _update_mitre_from_event(state, event_type, command)
        if state.c2_beacon_observed:
            state.mitre_techniques_observed.add("T1071")
            state.mitre_tactics_observed.add("Command and Control")

        # Keystroke tracking
        if "keystroke" in event_type:
            state.keystroke_count += 1

        # Compute running entropy score
        if state.command_entropies:
            state.entropy_score = sum(state.command_entropies) / len(state.command_entropies)

        # Compute automation score (ratio of unique commands to total commands)
        total = state.command_count
        unique = len(state.unique_commands)
        state.automation_score = (unique / total) if total > 0 else 1.0

        self._sessions[session_id] = state
        return state

    def remove(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    def cleanup_stale(self) -> int:
        now = datetime.now(timezone.utc)
        stale = [
            sid for sid, s in self._sessions.items()
            if s.last_event_time and (now - s.last_event_time).total_seconds() > self._session_timeout
        ]
        for sid in stale:
            self._sessions.pop(sid, None)
        return len(stale)

    def _evict_if_needed(self) -> None:
        if len(self._sessions) > self._max_sessions:
            sorted_sessions = sorted(
                self._sessions.items(),
                key=lambda x: x[1].last_event_time or datetime.min.replace(tzinfo=timezone.utc),
            )
            excess = len(sorted_sessions) - self._max_sessions
            for sid, _ in sorted_sessions[:excess]:
                self._sessions.pop(sid, None)

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)


def _update_mitre_from_event(state: SessionState, event_type: str, command: str) -> None:
    """Update observed MITRE techniques and tactics based on event."""
    event_lower = event_type.lower()
    cmd_lower = command.lower()

    mapping = [
        ({"connect", "connection", "new", "open", "probe", "scan"}, {"T1595", "T1046"}, {"Reconnaissance"}),
        ({"login", "auth", "password", "credential"}, {"T1110", "T1078"}, {"Credential Access"}),
        ({"command", "exec", "shell", "run"}, {"T1059"}, {"Execution"}),
        ({"dir", "ls", "find", "cat", "id", "whoami"}, {"T1087", "T1083"}, {"Discovery"}),
        ({"sudo", "su", "chmod", "chown", "exploit"}, {"T1068"}, {"Privilege Escalation"}),
        ({"download", "upload", "file_get", "file_put"}, {"T1105", "T1048"}, {"Exfiltration"}),
        ({"wget", "curl"}, {"T1105"}, {"Ingress Tool Transfer"}),
        ({"cron", "systemd", "service", "persistence", "at"}, {"T1053"}, {"Persistence"}),
        ({"history", "shred", "wipe", "rm ", "clear"}, {"T1070"}, {"Defense Evasion"}),
        ({"beacon", "c2", "callback", "reverse", "connect-back"}, {"T1071"}, {"Command and Control"}),
        ({"payload", "malware", "virus", "trojan", "rat"}, {"T1204"}, {"Execution"}),
        ({"encrypt", "ransom", "lock", "crypt", "bitcoin"}, {"T1486"}, {"Impact"}),
    ]

    for keywords, techs, tactics in mapping:
        if any(kw in event_lower for kw in keywords):
            state.mitre_techniques_observed.update(techs)
            state.mitre_tactics_observed.update(tactics)

    cmd_keywords = [
        ({"wget", "curl", "fetch"}, {"T1105"}, {"Ingress Tool Transfer"}),
        ({"sudo", "su", "chmod", "chown"}, {"T1068"}, {"Privilege Escalation"}),
        ({"cron", "at ", "systemd"}, {"T1053"}, {"Persistence"}),
        ({"nc ", "ncat", "socat"}, {"T1105"}, {"Ingress Tool Transfer"}),
        ({"scp", "rsync"}, {"T1048"}, {"Exfiltration"}),
        ({"bash -i", "sh -i", "python -c"}, {"T1059"}, {"Execution"}),
    ]
    for kws, techs, tactics in cmd_keywords:
        if any(kw in cmd_lower for kw in kws):
            state.mitre_techniques_observed.update(techs)
            state.mitre_tactics_observed.update(tactics)


# =========================================================================
# Behavior Stage Detector
# =========================================================================

class BehaviorStageDetector:
    """Detects attacker behavior stage from accumulated session state.

    Uses rule-based evidence thresholds to determine the current stage.
    Each stage requires specific evidence before it can be assigned,
    preventing premature classification from a single event.
    """

    # Evidence thresholds for each stage
    STAGE_EVIDENCE = {
        "reconnaissance": {
            "require": ["connection_count > 0"],
            "boost": ["directory_access", "file_access"],
            "min_events": 1,
        },
        "service_enumeration": {
            "require": ["connection_count > 0"],
            "boost": ["multiple_directories", "file_access"],
            "min_events": 2,
        },
        "credential_access": {
            "require": ["failed_login_count > 0"],
            "boost": ["credentials_observed", "rapid_failures"],
            "min_events": 2,
        },
        "interactive_login": {
            "require": ["successful_login"],
            "boost": ["post_login_command"],
            "min_events": 2,
        },
        "interactive_intrusion": {
            "require": ["successful_login", "command_count >= 3"],
            "boost": ["dangerous_commands", "high_command_diversity"],
            "min_events": 5,
        },
        "discovery": {
            "require": ["command_count >= 2"],
            "boost": ["recon_commands", "directory_access", "file_access"],
            "min_events": 3,
        },
        "privilege_escalation": {
            "require": ["privesc_attempts > 0"],
            "boost": ["privesc_commands", "successful_login"],
            "min_events": 5,
        },
        "collection": {
            "require": ["files_accessed or directories_visited"],
            "boost": ["multiple_files", "file_access"],
            "min_events": 3,
        },
        "data_access": {
            "require": ["files_accessed"],
            "boost": ["sensitive_files", "file_access"],
            "min_events": 5,
        },
        "data_exfiltration": {
            "require": ["exfiltration_attempted"],
            "boost": ["file_transfers", "external_connections"],
            "min_events": 5,
        },
        "persistence": {
            "require": ["persistence_attempts > 0"],
            "boost": ["cron_or_service", "ssh_key"],
            "min_events": 10,
        },
        "defense_evasion": {
            "require": ["defense_evasion_detected"],
            "boost": ["log_clearing", "history_removal"],
            "min_events": 5,
        },
        "command_and_control": {
            "require": ["c2_tool_downloaded"],
            "boost": ["external_connections", "periodic_behavior"],
            "min_events": 5,
        },
        "botnet_beacon": {
            "require": ["c2_beacon_observed", "event_count > 20"],
            "boost": ["periodic_connections", "low_command_diversity", "high_c2_consistency"],
            "min_events": 20,
        },
        "malware_delivery": {
            "require": ["payload_downloads > 0"],
            "boost": ["external_download", "wget_curl"],
            "min_events": 3,
        },
        "malware_execution": {
            "require": ["malware_execution"],
            "boost": ["script_execution", "payload_downloaded"],
            "min_events": 5,
        },
        "impact": {
            "require": ["malware_execution or command_count > 20"],
            "boost": ["destructive_commands", "encryption"],
            "min_events": 10,
        },
        "ransomware_activity": {
            "require": ["ransomware_indicators"],
            "boost": ["encryption", "file_mass_modification"],
            "min_events": 10,
        },
        "suspicious_automation": {
            "require": ["automation_score < 0.3"],
            "boost": ["high_event_rate", "low_entropy"],
            "min_events": 5,
        },
        "low_confidence_scanner": {
            "require": ["connection_count > 0", "command_count == 0"],
            "boost": ["no_interaction", "high_idle"],
            "min_events": 0,
        },
        "human_operator": {
            "require": ["command_count >= 5", "automation_score > 0.5"],
            "boost": ["high_entropy", "error_recovery", "varied_commands"],
            "min_events": 10,
        },
    }

    def __init__(self):
        pass

    def detect(self, state: SessionState) -> Tuple[str, float, Dict[str, Any]]:
        """Detect behavior stage from session state.

        Returns (stage, confidence, evidence_dict).
        """
        scores = {}
        evidence = {}

        for stage_name, rules in self.STAGE_EVIDENCE.items():
            stage_score, stage_evidence = self._evaluate_stage(stage_name, rules, state)
            if stage_score > 0:
                scores[stage_name] = stage_score
                evidence[stage_name] = stage_evidence

        if not scores:
            return "unknown", 0.0, {}

        # Sort by score descending
        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        top_stage = ranked[0][0]
        top_score = ranked[0][1]

        # Clamp confidence between 0.05 and 0.98
        confidence = min(max(top_score, 0.05), 0.98)

        return top_stage, confidence, evidence.get(top_stage, {})

    def _evaluate_stage(self, stage_name: str, rules: Dict[str, Any],
                        state: SessionState) -> Tuple[float, Dict[str, Any]]:
        """Evaluate whether session state matches a stage. Returns (score, evidence_details)."""
        evidence_details = {}
        satisfied = 0
        total_checks = 0

        # Check required conditions
        for req in rules.get("require", []):
            total_checks += 1
            if self._check_condition(req, state):
                satisfied += 1
                evidence_details[req] = True
            else:
                evidence_details[req] = False

        if total_checks == 0:
            return 0.0, {}

        # All required conditions must be met
        if satisfied < total_checks:
            return 0.0, evidence_details

        # Base score from requirements met
        base_score = 0.3

        # Boost from optional conditions
        boost_count = 0
        for boost in rules.get("boost", []):
            if self._check_condition(boost, state):
                boost_count += 1
                evidence_details[f"boost:{boost}"] = True

        total_boosts = len(rules.get("boost", []))
        boost_score = (boost_count / max(total_boosts, 1)) * 0.4 if total_boosts > 0 else 0.1

        # Event count factor — more events = higher confidence
        min_events = rules.get("min_events", 0)
        event_factor = min(1.0, state.event_count / max(min_events, 1))
        event_score = event_factor * 0.2

        # Small progression tiebreaker (minimal — reduces late-stage bias)
        stage_idx = BEHAVIOR_STAGES.index(stage_name) if stage_name in BEHAVIOR_STAGES else 0
        progression = (stage_idx + 1) / len(BEHAVIOR_STAGES)
        progression_score = progression * 0.03

        total = base_score + boost_score + event_score + progression_score
        return min(total, 1.0), evidence_details

    def _check_condition(self, condition: str, state: SessionState) -> bool:
        """Evaluate a condition string against session state."""
        condition = condition.strip()

        # Direct boolean lookups
        if condition == "successful_login":
            return state.successful_login
        if condition == "c2_beacon_observed":
            return state.c2_beacon_observed
        if condition == "c2_tool_downloaded":
            return state.c2_tool_downloaded
        if condition == "malware_execution":
            return state.malware_execution

        # "files_accessed or directories_visited"
        if " or " in condition:
            parts = condition.split(" or ")
            return any(self._check_condition(p.strip(), state) for p in parts)

        # Direct attribute lookups
        attr_map = {
            "directory_access": lambda: len(state.directories_visited) > 0,
            "file_access": lambda: len(state.files_accessed) > 0,
            "multiple_directories": lambda: len(state.directories_visited) > 1,
            "credentials_observed": lambda: len(state.credentials_used) > 0,
            "rapid_failures": lambda: state.failed_login_count > 3,
            "post_login_command": lambda: state.successful_login and state.command_count > 0,
            "dangerous_commands": lambda: state.tool_usage.get("dangerous_command", 0) > 0,
            "high_command_diversity": lambda: len(state.unique_commands) >= 4,
            "recon_commands": lambda: state.tool_usage.get("recon_command", 0) > 0,
            "privesc_commands": lambda: state.tool_usage.get("privesc", 0) > 0,
            "multiple_files": lambda: len(state.files_accessed) > 3,
            "sensitive_files": lambda: bool(state.files_accessed & {"passwd", "shadow", "config", ".env", "wp-config.php", "credentials", "key", "secret"}),
            "exfiltration_attempted": lambda: state.tool_usage.get("exfiltration", 0) > 0,
            "file_transfers": lambda: len(state.files_downloaded) + len(state.files_uploaded) > 0,
            "external_connections": lambda: state.c2_tool_downloaded,
            "cron_or_service": lambda: state.tool_usage.get("persistence", 0) > 0,
            "ssh_key": lambda: any("ssh" in c or "authorized_keys" in c for c in state.commands_run),
            "defense_evasion_detected": lambda: state.tool_usage.get("defense_evasion", 0) > 0,
            "log_clearing": lambda: any("history" in c or "log" in c for c in state.commands_run),
            "history_removal": lambda: any("history -c" in c or "rm" in c for c in state.commands_run),
            "periodic_behavior": lambda: self._detect_periodicity(state),
            "periodic_connections": lambda: self._detect_periodicity(state),
            "low_command_diversity": lambda: state.automation_score < 0.3,
            "external_download": lambda: state.tool_usage.get("file_download", 0) > 0,
            "wget_curl": lambda: any(c in " ".join(state.commands_run) for c in ("wget", "curl")),
            "script_execution": lambda: any(c in state.unique_commands for c in ("python", "perl", "ruby", "php", "bash", "sh")),
            "payload_downloaded": lambda: state.payload_downloads > 0,
            "destructive_commands": lambda: any("rm" in c or "kill" in c or "dd" in c for c in state.commands_run),
            "encryption": lambda: any(c in state.unique_commands for c in ("openssl", "gpg", "age", "crypt")),
            "ransomware_indicators": lambda: any(ind in " ".join(state.commands_run).lower() for ind in ("encrypt", "ransom", "bitcoin", "pay", "decrypt")),
            "high_event_rate": lambda: state.session_duration > 0 and state.event_count / max(state.session_duration, 1) > 2,
            "low_entropy": lambda: state.entropy_score < 2.0 if state.command_entropies else True,
            "high_c2_consistency": lambda: state.c2_interval_consistency > 0.7,
            "no_interaction": lambda: state.command_count == 0 and state.keystroke_count == 0,
            "high_idle": lambda: state.idle_time > state.session_duration * 0.5 if state.session_duration > 0 else False,
            "high_entropy": lambda: state.entropy_score > 3.0 if state.command_entropies else False,
            "error_recovery": lambda: False,
            "varied_commands": lambda: len(state.unique_commands) >= 5,
        }

        # Comparison conditions: "connection_count > 0", "command_count >= 3", etc.
        if any(op in condition for op in (">=", ">", "<=", "<", "==", "!=")):
            match = re.match(r"^(\w+)\s*(>=|>|<=|<|==|!=)\s*(\d+)$", condition)
            if match:
                attr_name, op, val_str = match.groups()
                attr_value = getattr(state, attr_name, None)
                val = int(val_str)
                if attr_value is not None:
                    try:
                        numeric_val = int(attr_value) if isinstance(attr_value, bool) else int(attr_value)
                        if op == ">=": return numeric_val >= val
                        if op == ">": return numeric_val > val
                        if op == "<=": return numeric_val <= val
                        if op == "<": return numeric_val < val
                        if op == "==": return numeric_val == val
                        if op == "!=": return numeric_val != val
                    except (ValueError, TypeError):
                        return False

        # Named attribute conditions
        if condition in attr_map:
            return attr_map[condition]()

        return False

    def _detect_periodicity(self, state: SessionState) -> bool:
        """Detect periodic behavior (e.g., C2 beacon intervals)."""
        if len(state.event_timestamps) < 8:
            return False
        intervals = []
        for i in range(1, len(state.event_timestamps)):
            d = (state.event_timestamps[i] - state.event_timestamps[i-1]).total_seconds()
            intervals.append(d)
        if not intervals:
            return False
        mean_interval = sum(intervals) / len(intervals)
        variance = sum((i - mean_interval) ** 2 for i in intervals) / len(intervals)
        # Low variance = periodic (stricter threshold)
        return variance < (mean_interval * 0.3 + 1) and mean_interval > 1.0

    def detect_transition(self, old_stage: str, new_stage: str) -> Optional[str]:
        """Detect if a stage transition is significant (forward progression or regression)."""
        if old_stage == new_stage:
            return None
        stages = BEHAVIOR_STAGES
        if old_stage in stages and new_stage in stages:
            old_idx = stages.index(old_stage)
            new_idx = stages.index(new_stage)
            if new_idx > old_idx:
                return "progression"
            return "regression"
        return None


# =========================================================================
# Confidence Evolver
# =========================================================================

class ConfidenceEvolver:
    """Evidence-weighted confidence that evolves as evidence accumulates.

    Confidence never jumps to 100% from a single event. It grows
    logarithmically with evidence volume and quality.
    """

    def __init__(self):
        pass

    def compute(self, state: SessionState, stage_confidence: float,
                stage_name: str) -> float:
        """Compute evolved confidence based on accumulated evidence.

        Combines: stage confidence, event count, evidence diversity,
        and behavioral consistency.
        """
        # Base: the stage detector's confidence
        base = stage_confidence

        # Event count factor — logarithmic growth
        event_n = min(state.event_count, 200)
        event_factor = math.log1p(event_n) / math.log1p(200)
        event_score = event_factor * 0.25

        # Evidence diversity — how many different types of evidence
        diversity = self._compute_diversity(state)
        diversity_score = min(diversity, 1.0) * 0.15

        # Behavioral consistency bonus
        consistency = self._compute_consistency(state, stage_name)
        consistency_score = consistency * 0.10

        # Automation penalty (automated scanners get slightly lower confidence)
        automation_penalty = 0.0
        if state.automation_score < 0.3 and stage_name in ("interactive_intrusion", "human_operator"):
            automation_penalty = 0.15

        # Duration factor — longer sessions = higher confidence
        duration_factor = min(1.0, state.session_duration / 600.0) if state.session_duration > 0 else 0
        duration_score = duration_factor * 0.05

        total = base + event_score + diversity_score + consistency_score + duration_score - automation_penalty
        return min(max(total, 0.05), 0.98)

    def _compute_diversity(self, state: SessionState) -> float:
        """Compute evidence diversity (0-1). How many different evidence types exist."""
        evidence_types = 0

        if state.connection_count > 0: evidence_types += 1
        if state.failed_login_count > 0: evidence_types += 1
        if state.successful_login: evidence_types += 1
        if state.command_count > 0: evidence_types += 1
        if state.files_accessed: evidence_types += 1
        if state.files_downloaded: evidence_types += 1
        if state.files_uploaded: evidence_types += 1
        if state.directories_visited: evidence_types += 1
        if state.payload_downloads > 0: evidence_types += 1
        if state.c2_tool_downloaded: evidence_types += 1
        if state.c2_beacon_observed: evidence_types += 1
        if state.persistence_attempts > 0: evidence_types += 1
        if state.privesc_attempts > 0: evidence_types += 1
        if state.malware_execution: evidence_types += 1
        if state.queries_executed: evidence_types += 1
        if state.credentials_used: evidence_types += 1

        return min(evidence_types / 16.0, 1.0)

    def _compute_consistency(self, state: SessionState, stage_name: str) -> float:
        """Compute behavioral consistency score. Higher = more consistent with stage."""
        mapping = {
            "reconnaissance": lambda: state.connection_count > 0 and state.command_count == 0,
            "credential_access": lambda: state.failed_login_count > max(state.command_count, 1),
            "interactive_intrusion": lambda: state.command_count > max(state.keystroke_count * 0.5, 3),
            "discovery": lambda: len(state.directories_visited) + len(state.files_accessed) > state.command_count * 0.5,
            "malware_delivery": lambda: state.payload_downloads > state.command_count * 0.3,
            "botnet_beacon": lambda: state.c2_beacon_observed and state.c2_interval_consistency > 0.7 and state.c2_event_count >= 6,
            "human_operator": lambda: state.automation_score > 0.5 and state.command_count > 5,
            "low_confidence_scanner": lambda: state.connection_count > state.command_count * 5,
        }
        fn = mapping.get(stage_name)
        if fn:
            return 0.8 if fn() else 0.3
        return 0.5


# =========================================================================
# Attacker Profiler
# =========================================================================

class AttackerProfiler:
    """Estimates attacker characteristics from observed behavior."""

    def __init__(self):
        pass

    def profile(self, state: SessionState) -> Dict[str, Any]:
        """Build a profile of the attacker."""
        is_automated = self._is_automated(state)
        skill_level = self._estimate_skill(state)
        likely_tool = self._detect_tool(state)
        objectives = self._estimate_objectives(state)

        return {
            "attacker_type": "automated" if is_automated else "human",
            "automation_confidence": 1.0 - state.automation_score if is_automated else state.automation_score,
            "skill_level": skill_level,
            "likely_tool": likely_tool,
            "estimated_objectives": objectives,
            "behavior_consistency": round(state.automation_score, 3),
            "command_diversity": len(state.unique_commands),
        }

    def _is_automated(self, state: SessionState) -> bool:
        """Determine if the attacker is automated or human."""
        if state.event_count == 0:
            return True

        # Automated indicators
        low_diversity = state.automation_score < 0.3
        no_idle = state.idle_time < 1.0 and state.event_count > 5
        perfect_timing = self._detect_perfect_timing(state)
        no_errors = all("error" not in c.lower() for c in state.commands_run) if state.commands_run else True

        # Human indicators
        high_entropy = state.entropy_score > 3.5 if state.command_entropies else False
        typos = any(self._has_typo(c) for c in state.commands_run) if state.commands_run else False
        varied_pacing = self._detect_varied_pacing(state)
        exploration = self._detect_exploration(state)

        auto_score = sum([low_diversity, no_idle, perfect_timing, no_errors])
        human_score = sum([high_entropy, typos, varied_pacing, exploration])

        return auto_score >= human_score

    def _has_typo(self, cmd: str) -> bool:
        """Detect common typos in commands (human indicator)."""
        typos = {"sl", "cst", "grep", "pwd", "cml", "wget", "cuRL"}
        parts = cmd.lower().split()
        return any(p in typos for p in parts) if parts else False

    def _detect_perfect_timing(self, state: SessionState) -> bool:
        if len(state.event_timestamps) < 3:
            return False
        intervals = []
        for i in range(1, len(state.event_timestamps)):
            d = (state.event_timestamps[i] - state.event_timestamps[i-1]).total_seconds()
            intervals.append(d)
        return len(set(round(i, 1) for i in intervals)) <= 2

    def _detect_varied_pacing(self, state: SessionState) -> bool:
        if len(state.event_timestamps) < 4:
            return False
        intervals = []
        for i in range(1, len(state.event_timestamps)):
            d = (state.event_timestamps[i] - state.event_timestamps[i-1]).total_seconds()
            intervals.append(d)
        if not intervals:
            return False
        mean_interval = sum(intervals) / len(intervals)
        variance = sum((i - mean_interval) ** 2 for i in intervals) / len(intervals)
        return variance > mean_interval * 2

    def _detect_exploration(self, state: SessionState) -> bool:
        """Detect if attacker explores the system (human behavior)."""
        recon_ratio = state.tool_usage.get("recon_command", 0) / max(state.command_count, 1)
        file_ratio = len(state.files_accessed) / max(state.event_count, 1)
        dir_ratio = len(state.directories_visited) / max(state.command_count, 1)
        return recon_ratio > 0.3 or file_ratio > 0.2 or dir_ratio > 0.3

    def _estimate_skill(self, state: SessionState) -> str:
        """Estimate attacker skill level."""
        if state.event_count == 0:
            return "unknown"

        # High skill indicators
        uses_evasion = state.tool_usage.get("defense_evasion", 0) > 0
        uses_privilege_escalation = state.privesc_attempts > 0
        uses_persistence = state.persistence_attempts > 0
        multi_stage = len(state.mitre_tactics_observed) >= 3
        uses_encryption = any(c in state.unique_commands for c in ("openssl", "gpg", "age"))

        high_skill = uses_evasion + uses_privilege_escalation + uses_persistence + multi_stage + uses_encryption

        if high_skill >= 3:
            return "advanced"
        elif high_skill >= 1:
            return "intermediate"
        elif state.command_count > 0:
            return "script_kiddie"
        return "novice"

    def _detect_tool(self, state: SessionState) -> str:
        """Detect likely attacker tool."""
        all_commands = " ".join(state.commands_run).lower()
        unique_cmds = state.unique_commands

        # Nmap: scan patterns
        if any(c in all_commands for c in ("nmap", "masscan", "zmap")):
            return "nmap/masscan"

        # Metasploit: msf patterns
        if any(c in all_commands for c in ("msfconsole", "msfvenom", "exploit/multi", "use ")):
            return "metasploit"

        # Hydra/medusa: brute force patterns
        if state.failed_login_count > 20 and state.command_count == 0:
            return "hydra/medusa"

        # SQLmap
        if "sqlmap" in all_commands:
            return "sqlmap"

        # WPScan
        if "wpscan" in all_commands:
            return "wpscan"

        # Gobuster/dirb
        if any(c in unique_cmds for c in ("gobuster", "dirb", "dirbuster")):
            return "gobuster/dirb"

        # Python-based tools
        if "python" in unique_cmds and state.payload_downloads > 0:
            return "custom_python_script"

        # Manual SSH
        if state.honeypot == "ssh" and state.successful_login and state.command_count > 5:
            return "manual_ssh_interactive"

        return "unknown"

    def _estimate_objectives(self, state: SessionState) -> List[str]:
        """Estimate attacker objectives from observed behavior."""
        objectives = []
        cred_count = len(state.credentials_used)

        if cred_count > 0:
            objectives.append("credential_theft")
        if state.files_downloaded:
            objectives.append("data_theft")
        if state.malware_execution:
            objectives.append("malware_deployment")
        if state.persistence_attempts > 0:
            objectives.append("persistent_access")
        if state.privesc_attempts > 0:
            objectives.append("privilege_escalation")
        if state.c2_beacon_observed:
            objectives.append("command_and_control")
        if state.lateral_movement_attempts > 0:
            objectives.append("lateral_movement")
        if len(state.directories_visited) > 5:
            objectives.append("network_reconnaissance")
        if state.payload_downloads > 0:
            objectives.append("payload_staging")

        if not objectives:
            if state.connection_count > 0:
                objectives.append("probing")
            else:
                objectives.append("unknown")

        return objectives

# =========================================================================
# Campaign Intelligence
# =========================================================================

class CampaignIntelligence:
    """Aggregates session behaviors into campaign-level intelligence."""

    def __init__(self):
        self._campaigns: Dict[str, Dict[str, Any]] = {}

    def add_session(self, campaign_id: str, session_state: SessionState,
                    session_prediction: Dict[str, Any]) -> None:
        """Add a session's behavior to campaign intelligence."""
        if campaign_id not in self._campaigns:
            self._campaigns[campaign_id] = self._init_campaign(campaign_id, session_state)

        camp = self._campaigns[campaign_id]

        # Track behavior history
        stage = session_prediction.get("behavior_stage", "unknown")
        if stage not in camp["stage_frequencies"]:
            camp["stage_frequencies"][stage] = 0
        camp["stage_frequencies"][stage] += 1
        camp["session_count"] += 1

        # Track tools
        tools = session_prediction.get("attacker_profile", {}).get("likely_tool")
        if tools and tools != "unknown":
            if tools not in camp["tools_used"]:
                camp["tools_used"][tools] = 0
            camp["tools_used"][tools] += 1

        # Track MITRE progression
        camp["mitre_tactics"].update(session_state.mitre_tactics_observed)
        camp["mitre_techniques"].update(session_state.mitre_techniques_observed)

        # Update risk evolution
        risk = session_prediction.get("risk_score", 0)
        camp["risk_evolution"].append(risk)
        camp["max_risk"] = max(camp["max_risk"], risk)

        # Update confidence trend
        conf = session_prediction.get("confidence", 0)
        camp["confidence_trend"].append(conf)

        # Track stage evolution (chronological)
        camp["stage_evolution"].append({
            "stage": stage,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "confidence": conf,
        })

    def _init_campaign(self, campaign_id: str, state: SessionState) -> Dict[str, Any]:
        return {
            "campaign_id": campaign_id,
            "attacker_ip": state.src_ip,
            "start_time": datetime.now(timezone.utc).isoformat(),
            "session_count": 0,
            "stage_frequencies": {},
            "tools_used": {},
            "mitre_tactics": set(),
            "mitre_techniques": set(),
            "risk_evolution": [],
            "confidence_trend": [],
            "stage_evolution": [],
            "max_risk": 0,
        }

    def get_intelligence(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Get compiled campaign intelligence."""
        camp = self._campaigns.get(campaign_id)
        if not camp:
            return None

        # Determine dominant stage
        dominant_stage = max(camp["stage_frequencies"], key=camp["stage_frequencies"].get) if camp["stage_frequencies"] else "unknown"

        # Determine primary tool
        primary_tool = max(camp["tools_used"], key=camp["tools_used"].get) if camp["tools_used"] else "unknown"

        # Overall risk
        avg_risk = sum(camp["risk_evolution"]) / max(len(camp["risk_evolution"]), 1) if camp["risk_evolution"] else 0

        # Trend direction
        conf_trend = "increasing" if len(camp["confidence_trend"]) >= 2 and camp["confidence_trend"][-1] > camp["confidence_trend"][0] else "stable"

        # Predicted next stage
        next_stage = self._predict_next_stage(camp["stage_evolution"]) if camp["stage_evolution"] else "unknown"

        # Sophistication
        sophistication = self._estimate_sophistication(camp)

        return {
            "campaign_id": campaign_id,
            "attacker_ip": camp["attacker_ip"],
            "session_count": camp["session_count"],
            "dominant_behavior_stage": dominant_stage,
            "primary_tool": primary_tool,
            "tools_used": list(camp["tools_used"].keys()),
            "mitre_tactics": list(camp["mitre_tactics"]),
            "mitre_techniques": list(camp["mitre_techniques"]),
            "overall_risk": round(avg_risk, 3),
            "max_risk": round(camp["max_risk"], 3),
            "confidence_trend": conf_trend,
            "stage_evolution": camp["stage_evolution"],
            "predicted_next_stage": next_stage,
            "estimated_sophistication": sophistication,
        }

    def _predict_next_stage(self, stage_evolution: List[Dict]) -> str:
        """Predict the next likely stage based on progression."""
        if not stage_evolution:
            return "unknown"

        stages_seen = [s["stage"] for s in stage_evolution]
        current_stage = stages_seen[-1] if stages_seen else "unknown"

        BEHAVIOR_CHAIN = [
            "low_confidence_scanner", "reconnaissance", "service_enumeration",
            "credential_access", "interactive_login", "interactive_intrusion",
            "discovery", "privilege_escalation", "collection", "data_access",
            "data_exfiltration", "persistence", "defense_evasion",
            "command_and_control", "malware_delivery", "malware_execution",
            "impact", "ransomware_activity",
        ]

        if current_stage in BEHAVIOR_CHAIN:
            idx = BEHAVIOR_CHAIN.index(current_stage)
            if idx < len(BEHAVIOR_CHAIN) - 1:
                return BEHAVIOR_CHAIN[idx + 1]

        return "impact"

    def _estimate_sophistication(self, camp: Dict) -> str:
        """Estimate campaign sophistication level."""
        high_risk_count = sum(1 for r in camp["risk_evolution"] if r > 0.7)
        tactic_diversity = len(camp["mitre_tactics"])
        tool_diversity = len(camp["tools_used"])
        stage_progression = len(camp["stage_evolution"])

        score = high_risk_count + tactic_diversity + tool_diversity + stage_progression

        if score >= 10:
            return "apt"
        elif score >= 6:
            return "advanced"
        elif score >= 3:
            return "moderate"
        return "low"


# =========================================================================
# Behavior Aggregator
# =========================================================================

class BehaviorAggregator:
    """Aggregates raw session state into behavioral metrics."""

    def aggregate(self, state: SessionState) -> Dict[str, Any]:
        """Compute behavioral metrics from session state."""
        return {
            "total_events": state.event_count,
            "session_duration_seconds": round(state.session_duration, 1),
            "idle_time_seconds": round(state.idle_time, 1),
            "event_rate": round(state.event_count / max(state.session_duration, 1), 3) if state.session_duration > 0 else 0,
            "command_rate": round(state.command_count / max(state.session_duration, 1), 3) if state.session_duration > 0 else 0,
            "login_success_rate": round(state.successful_login / max(state.failed_login_count + (1 if state.successful_login else 0), 1), 3),
            "command_diversity": len(state.unique_commands),
            "command_repetitiveness": 1.0 - state.automation_score,
            "avg_command_entropy": round(state.entropy_score, 3),
            "unique_commands_ratio": round(state.automation_score, 3),
            "directory_depth": max(len(d.split("/")) for d in state.directories_visited) if state.directories_visited else 0,
            "file_access_count": len(state.files_accessed),
            "credential_count": len(state.credentials_used),
            "payload_count": state.payload_downloads + state.payload_uploads,
            "tool_count": len(state.tool_usage),
            "mitre_tactic_count": len(state.mitre_tactics_observed),
            "mitre_technique_count": len(state.mitre_techniques_observed),
            "sequence_length": len(state.sequence_history),
        }

    def compute_risk(self, state: SessionState) -> float:
        """Compute a risk score (0-1) from session state."""
        risk = 0.0

        # Malicious actions
        if state.malware_execution: risk += 0.30
        if state.c2_beacon_observed: risk += 0.35
        if state.c2_tool_downloaded and not state.c2_beacon_observed: risk += 0.10
        if state.payload_downloads > 0: risk += 0.20
        if state.persistence_attempts > 0: risk += 0.20
        if state.privesc_attempts > 0: risk += 0.20
        if state.tool_usage.get("exfiltration", 0) > 0: risk += 0.25

        # Volume-based
        if state.command_count > 50: risk += 0.15
        elif state.command_count > 20: risk += 0.10
        if state.failed_login_count > 100: risk += 0.15
        elif state.failed_login_count > 20: risk += 0.10

        # MITRE diversity (more tactics = higher risk)
        mitre_risk = len(state.mitre_tactics_observed) * 0.05
        risk += mitre_risk

        return min(risk, 1.0)

    def compute_probability_distribution(self, state: SessionState,
                                          primary_stage: str,
                                          primary_confidence: float) -> List[Dict[str, Any]]:
        """Compute probability distribution across all behavior stages."""
        dist = []
        remaining = max(0.0, 1.0 - primary_confidence)

        for stage in BEHAVIOR_STAGES:
            if stage == primary_stage:
                prob = primary_confidence
            else:
                prob = self._estimate_stage_probability(state, stage, remaining)
            if prob > 0.001:
                dist.append({"stage": stage, "probability": round(prob, 4)})

        dist.sort(key=lambda x: x["probability"], reverse=True)
        return dist

    def _estimate_stage_probability(self, state: SessionState, stage: str,
                                     remaining: float) -> float:
        """Estimate probability for non-primary stages."""
        base_map = {
            "reconnaissance": 0.08, "service_enumeration": 0.06,
            "credential_access": 0.10, "interactive_login": 0.06,
            "interactive_intrusion": 0.05, "discovery": 0.08,
            "privilege_escalation": 0.04, "collection": 0.05,
            "data_access": 0.04, "data_exfiltration": 0.04,
            "persistence": 0.03, "defense_evasion": 0.03,
            "command_and_control": 0.04, "botnet_beacon": 0.03,
            "malware_delivery": 0.04, "malware_execution": 0.03,
            "impact": 0.02, "ransomware_activity": 0.02,
            "suspicious_automation": 0.05, "low_confidence_scanner": 0.05,
            "human_operator": 0.03,
        }

        base = base_map.get(stage, 0.01)
        adjusted = base * remaining
        if adjusted < 0.001:
            return 0.0

        # Boost if evidence exists
        if stage == "credential_access" and state.failed_login_count > 0:
            adjusted *= 2
        if stage == "discovery" and state.tool_usage.get("recon_command", 0) > 0:
            adjusted *= 1.5
        if stage == "malware_delivery" and state.payload_downloads > 0:
            adjusted *= 2
        if stage == "command_and_control" and state.c2_tool_downloaded:
            adjusted *= 2

        return min(adjusted, remaining * 0.5)


# =========================================================================
# Behavior Evolution Engine
# =========================================================================

class BehaviorEvolutionEngine:
    """Main orchestrator for the Behavior Evolution Engine.

    Processes events sequentially, maintaining per-session state.
    Returns rich behavior predictions that evolve as evidence accumulates.
    """

    def __init__(self):
        self.state_manager = SessionStateManager()
        self.stage_detector = BehaviorStageDetector()
        self.confidence_evolver = ConfidenceEvolver()
        self.behavior_aggregator = BehaviorAggregator()
        self.attacker_profiler = AttackerProfiler()
        self.campaign_intelligence = CampaignIntelligence()
        self._inference_times: List[float] = []

    def process_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single event through the behavior evolution pipeline.

        Returns a rich prediction dict with behavior stage, confidence,
        evidence chain, and attacker profile.
        """
        t0 = time.perf_counter()

        session_id = event.get("session_id", event.get("id", str(uuid.uuid4())))
        campaign_id = event.get("campaign_id", "")

        # 1. Update session state
        state = self.state_manager.update(session_id, event)

        # 2. Aggregate behavioral metrics
        metrics = self.behavior_aggregator.aggregate(state)

        # 3. Detect behavior stage
        stage, stage_conf, evidence = self.stage_detector.detect(state)

        # 4. Track stage transition
        old_stage = state.behavior_stage
        transition = self.stage_detector.detect_transition(old_stage, stage)
        if stage != old_stage:
            now = datetime.now(timezone.utc)
            state.stage_history.append({
                "stage": stage,
                "confidence": stage_conf,
                "timestamp": now.isoformat(),
                "transition": transition if transition else "initial",
                "event_count": state.event_count,
            })
            state.behavior_stage = stage

        # 5. Compute evolved confidence
        confidence = self.confidence_evolver.compute(state, stage_conf, stage)

        # 6. Update state confidence
        state.current_confidence = confidence

        # 7. Compute risk score
        risk_score = self.behavior_aggregator.compute_risk(state)

        # 7b. Record prediction timeline
        now = datetime.now(timezone.utc)
        state.prediction_timeline.append({
            "stage": stage,
            "confidence": round(confidence, 4),
            "risk_score": round(risk_score, 3),
            "timestamp": now.isoformat(),
            "event_count": state.event_count,
        })
        if len(state.prediction_timeline) > 200:
            state.prediction_timeline = state.prediction_timeline[-200:]

        # 8. Compute probability distribution
        prob_dist = self.behavior_aggregator.compute_probability_distribution(state, stage, confidence)

        # 9. Profile attacker
        attacker_profile = self.attacker_profiler.profile(state)

        # 10. Predict next stage
        next_stage = self._predict_next_stage(stage, state)

        # 11. Build evidence chain
        evidence_chain = self._build_evidence_chain(state, stage, evidence)

        # 12. Track inference time
        t1 = time.perf_counter()
        self._inference_times.append((t1 - t0) * 1000)
        if len(self._inference_times) > 100:
            self._inference_times.pop(0)

        # 13. Build backward-compatible attack_type
        attack_type = STAGE_TO_ATTACK_TYPE.get(stage, "unknown")

        # 14. Build result
        result = {
            "model_used": "behavior_evolution",
            "model_version": "2.0.0",

            "behavior_stage": stage,
            "confidence": round(confidence, 4),
            "risk_score": round(risk_score, 3),
            "severity": STAGE_SEVERITY.get(stage, "medium"),

            "probability_distribution": prob_dist,
            "evidence_chain": evidence_chain,
            "top_features": self._get_top_features(state, evidence),

            "attacker_profile": attacker_profile,
            "predicted_next_stage": next_stage,

            "stage_history": state.stage_history[-5:],
            "prediction_evolution": state.prediction_timeline[-50:],

            "session_summary": {
                "session_id": session_id,
                "src_ip": state.src_ip,
                "honeypot": state.honeypot,
                "event_count": state.event_count,
                "command_count": state.command_count,
                "session_duration": round(state.session_duration, 1),
                "behavioral_metrics": metrics,
                "mitre_tactics": list(state.mitre_tactics_observed),
                "mitre_techniques": list(state.mitre_techniques_observed),
            },

            # Backward compatibility fields
            "attack_type": attack_type,
            "anomaly_score": risk_score,
            "is_anomaly": risk_score > 0.5,
        }

        # 15. Campaign intelligence (if campaign_id available)
        if campaign_id:
            self.campaign_intelligence.add_session(campaign_id, state, result)
            result["campaign_intelligence"] = self.campaign_intelligence.get_intelligence(campaign_id)

        return result

    def get_session_state(self, session_id: str) -> Optional[SessionState]:
        """Get current state for a session."""
        return self.state_manager.get(session_id)

    def get_session_summary(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get full behavioral summary for a session."""
        state = self.state_manager.get(session_id)
        if not state:
            return None
        return {
            "session_id": state.session_id,
            "src_ip": state.src_ip,
            "honeypot": state.honeypot,
            "duration": state.session_duration,
            "event_count": state.event_count,
            "behavior_stage": state.behavior_stage,
            "confidence": state.current_confidence,
            "risk_score": self.behavior_aggregator.compute_risk(state),
            "stage_history": state.stage_history,
            "behavioral_metrics": self.behavior_aggregator.aggregate(state),
            "attacker_profile": self.attacker_profiler.profile(state),
            "mitre_tactics": list(state.mitre_tactics_observed),
            "mitre_techniques": list(state.mitre_techniques_observed),
        }

    def get_campaign_intelligence(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Get compiled campaign intelligence."""
        return self.campaign_intelligence.get_intelligence(campaign_id)

    def cleanup_stale_sessions(self) -> int:
        """Remove stale sessions. Returns count removed."""
        return self.state_manager.cleanup_stale()

    def _predict_next_stage(self, current_stage: str, state: SessionState) -> str:
        """Predict the next likely behavior stage."""
        BEHAVIOR_CHAIN = [
            "low_confidence_scanner", "reconnaissance", "service_enumeration",
            "credential_access", "interactive_login", "interactive_intrusion",
            "discovery", "privilege_escalation", "collection", "data_access",
            "data_exfiltration", "persistence", "defense_evasion",
            "command_and_control", "malware_delivery", "malware_execution",
            "impact", "ransomware_activity",
        ]

        if current_stage in BEHAVIOR_CHAIN:
            idx = BEHAVIOR_CHAIN.index(current_stage)
            if idx < len(BEHAVIOR_CHAIN) - 1:
                return BEHAVIOR_CHAIN[idx + 1]

        return "impact"

    def _build_evidence_chain(self, state: SessionState, stage: str,
                               evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Build human-readable evidence chain for the current prediction."""
        chain = []

        evidence_messages = {
            "connection_count > 0": "Connection established to honeypot",
            "failed_login_count > 0": "Failed login attempts detected",
            "successful_login": "Successful authentication observed",
            "command_count >= 3": "Multiple commands executed",
            "command_count >= 2": "Multiple commands executed",
            "command_count >= 5": "Significant command activity",
            "privesc_attempts > 0": "Privilege escalation attempts detected",
            "malware_execution": "Malware execution detected",
            "c2_tool_downloaded": "Remote tool download detected (curl/wget to URL)",
            "c2_beacon_observed": "C2 beacon communication observed (periodic callbacks)",
            "payload_downloads > 0": "Payload downloads detected",
            "persistence_attempts > 0": "Persistence mechanisms attempted",
            "exfiltration_attempted": "Data exfiltration attempt detected",
            "defense_evasion_detected": "Defense evasion techniques observed",
        }

        for condition, result in evidence.items():
            if result is True:
                key = condition
                if condition.startswith("boost:"):
                    key = condition[6:]
                msg = evidence_messages.get(key, key.replace("_", " ").title())
                chain.append({
                    "evidence": msg,
                    "condition": condition,
                    "contributes_to": stage,
                })

        # Add behavioral metrics to evidence chain
        if state.command_count > 0:
            chain.append({
                "evidence": f"Executed {state.command_count} commands ({len(state.unique_commands)} unique)",
                "metric": "command_count",
                "value": state.command_count,
                "contributes_to": stage,
            })
        if state.failed_login_count > 0:
            chain.append({
                "evidence": f"{state.failed_login_count} failed login attempts",
                "metric": "failed_login_count",
                "value": state.failed_login_count,
                "contributes_to": stage,
            })
        if state.files_accessed:
            chain.append({
                "evidence": f"Accessed {len(state.files_accessed)} files",
                "metric": "files_accessed",
                "value": len(state.files_accessed),
                "contributes_to": stage,
            })
        if state.payload_downloads > 0:
            chain.append({
                "evidence": f"Downloaded {state.payload_downloads} payloads",
                "metric": "payload_downloads",
                "value": state.payload_downloads,
                "contributes_to": stage,
            })
        if state.mitre_tactics_observed:
            chain.append({
                "evidence": f"Observed MITRE tactics: {', '.join(state.mitre_tactics_observed)}",
                "metric": "mitre_tactics",
                "value": len(state.mitre_tactics_observed),
                "contributes_to": stage,
            })

        return chain

    def _get_top_features(self, state: SessionState,
                           evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Get top contributing features for the current prediction."""
        features = []

        feature_defs = [
            ("command_count", state.command_count, 0.25),
            ("failed_login_count", state.failed_login_count, 0.20),
            ("successful_login", 1 if state.successful_login else 0, 0.20),
            ("payload_downloads", state.payload_downloads, 0.18),
            ("persistence_attempts", state.persistence_attempts, 0.15),
            ("privesc_attempts", state.privesc_attempts, 0.15),
            ("c2_tool_download", 1 if state.c2_tool_downloaded else 0, 0.10),
            ("c2_beacon", 1 if state.c2_beacon_observed else 0, 0.25),
            ("malware_execution", 1 if state.malware_execution else 0, 0.15),
            ("command_diversity", len(state.unique_commands), 0.12),
            ("file_access_count", len(state.files_accessed), 0.10),
            ("directory_count", len(state.directories_visited), 0.08),
            ("credential_count", len(state.credentials_used), 0.08),
            ("event_count", state.event_count, 0.05),
            ("session_duration", state.session_duration, 0.05),
            ("automation_score", state.automation_score, 0.05),
            ("entropy_score", state.entropy_score, 0.03),
            ("mitre_tactic_count", len(state.mitre_tactics_observed), 0.08),
            ("mitre_technique_count", len(state.mitre_techniques_observed), 0.06),
        ]

        for name, value, weight in feature_defs:
            if value > 0:
                features.append({
                    "feature": name,
                    "value": value,
                    "impact": round(weight, 3),
                    "category": self._get_feature_category(name),
                })

        features.sort(key=lambda x: abs(x["impact"]), reverse=True)
        return features[:15]

    def _get_feature_category(self, feature_name: str) -> str:
        categories = {
            "command": "execution",
            "login": "credential",
            "payload": "malware",
            "file": "collection",
            "directory": "discovery",
            "mitre": "intelligence",
            "c2": "c2",
            "beacon": "c2",
            "tool_download": "c2",
            "malware": "malware",
            "persistence": "persistence",
            "privesc": "privilege_escalation",
            "credential": "credential",
            "event": "general",
            "session": "general",
            "automation": "behavioral",
            "entropy": "behavioral",
        }
        for key, cat in categories.items():
            if key in feature_name.lower():
                return cat
        return "other"


# =========================================================================
# Global singleton
# =========================================================================

_behavior_engine: Optional[BehaviorEvolutionEngine] = None


def get_behavior_engine() -> BehaviorEvolutionEngine:
    """Get or create the global behavior engine singleton."""
    global _behavior_engine
    if _behavior_engine is None:
        _behavior_engine = BehaviorEvolutionEngine()
        logger.info("Behavior Evolution Engine initialized")
    return _behavior_engine


def reset_behavior_engine() -> None:
    """Reset the behavior engine (useful for testing)."""
    global _behavior_engine
    _behavior_engine = None
