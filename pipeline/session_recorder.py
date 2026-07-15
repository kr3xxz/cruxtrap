"""SessionRecorder — aggregates per-action events into complete session records.

Reads from honeypot:session:actions Redis stream using consumer groups,
compresses action sequences, detects tools, classifies behavior, and stores
in PostgreSQL. Origin-aware — only attacker-origin sessions contribute to
campaigns, alerts, and investigations.
"""

import os
import json
import gzip
import uuid
import logging
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Optional

import redis.asyncio as aioredis
import asyncpg
from prometheus_client import Counter, REGISTRY

from pipeline.session_events import (
    SESSION_STREAM_PREFIX,
    deserialize_event,
)
from pipeline.schemas import (
    TelemetryOrigin,
    ORIGIN_IS_INTERNAL,
    ORIGIN_PRODUCES_INVESTIGATION,
    ORIGIN_PRODUCES_CAMPAIGN,
)

SESSION_ACTIONS_STREAM = "honeypot:session:actions"
CONSUMER_GROUP = "honeypot:session:recorder"

try:
    SESSION_ACTIONS = Counter(
        "session_actions_total", "Session actions processed", ["honeypot"]
    )
except ValueError:
    SESSION_ACTIONS = REGISTRY._names_to_collectors["session_actions_total"]
try:
    SESSION_TOOL_DETECTIONS = Counter(
        "session_tool_detections_total",
        "Tool signatures detected in sessions",
        ["tool"],
    )
except ValueError:
    SESSION_TOOL_DETECTIONS = REGISTRY._names_to_collectors[
        "session_tool_detections_total"
    ]

logger = logging.getLogger("pipeline.session_recorder")

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))
PG_DSN = os.environ.get(
    "PG_DSN",
    f"postgresql://{os.environ.get('POSTGRES_USER', 'cruxtrap')}:{os.environ.get('POSTGRES_PASSWORD', 'changeme_pr0ducti0n')}@"
    f"{os.environ.get('POSTGRES_HOST', 'postgres')}:{os.environ.get('POSTGRES_PORT', '5432')}/"
    f"{os.environ.get('POSTGRES_DB', 'cruxtrap')}",
)

SESSION_TIMEOUT = timedelta(minutes=5)
BATCH_SIZE = 50
FLUSH_INTERVAL = 15


class ToolDetector:
    SIGNATURES = {
        "sqlmap": {
            "indicators": [
                ("user_agent", "sqlmap"),
                ("query_params", r"(%27|%22|%3C|%3E|--|union|select.*from)"),
                ("http_query", r"(sleep\(\d+\)|benchmark\(|pg_sleep|waitfor\s+delay)"),
            ],
            "attack_type": "sql_injection",
        },
        "nmap": {
            "indicators": [
                ("user_agent", r"Nmap|nmap"),
                ("connection_order", "multiple_ports_rapid"),
                ("src_port", r"0"),
            ],
            "attack_type": "port_scan",
        },
        "metasploit": {
            "indicators": [
                ("user_agent", r"Metasploit|Mozilla/5.0 \(Windows NT 6.1"),
                ("path", r"(admin|setup|config|\.\.\/)"),
                ("payload", r"(cmd=|exec=|passthru|shell_exec|system\()"),
            ],
            "attack_type": "ransomware_probe",
        },
        "gobuster": {
            "indicators": [
                ("user_agent", r"Go-http-client|gobuster"),
                ("path_404_ratio", "high"),
            ],
            "attack_type": "directory_traversal",
        },
        "hydra": {
            "indicators": [
                ("login_count", r"10"),
                ("login_failure_ratio", "high"),
            ],
            "attack_type": "brute_force",
        },
        "nikto": {
            "indicators": [
                ("user_agent", r"Nikto|nikto"),
                ("http_header", r"http://cirt.net/nikto2"),
                ("path", r"(/cgi-bin/|/test/|/admin/)"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "wpscan": {
            "indicators": [
                ("user_agent", r"WPScan|wpscan"),
                ("path", r"(/wp-json/|/wp-admin/|/wp-content/|/xmlrpc\.php)"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "masscan": {
            "indicators": [
                ("src_port", r"^0$"),
                ("event_type", r"connection|probe"),
            ],
            "attack_type": "port_scan",
        },
        "acunetix": {
            "indicators": [
                ("user_agent", r"acunetix|Acunetix|AcuMonitor"),
                ("http_header", r"Acunetix|acunetix"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "burpsuite": {
            "indicators": [
                ("user_agent", r"Burp|BurpSuite|burpsuite"),
                ("http_header", r"Accept:.*\*/*\*/*"),
            ],
            "attack_type": "vulnerability_scan",
        },
        "hydra_ssh": {
            "indicators": [
                ("login_count", r"10"),
                ("credential_count", r"5"),
            ],
            "attack_type": "brute_force",
        },
        "ransomware_probe": {
            "indicators": [
                ("command", r"(vssadmin|wmic|bcdedit|wevtutil|shutdown /r|schtasks)"),
                ("command", r"(net share|net use|net view|dir /s)"),
            ],
            "attack_type": "ransomware_probe",
        },
        "cobalt_strike": {
            "indicators": [
                ("user_agent", r"Mozilla/5\.0 \(Windows NT"),
                ("http_header", r"Accept: \*/\*"),
                ("http_header", r"Cache-Control: no-cache"),
            ],
            "attack_type": "botnet_beacon",
        },
        "filezilla": {
            "indicators": [
                ("command", r"SYST"),
                ("command", r"PWD"),
                ("command", r"TYPE I"),
            ],
            "attack_type": "normal_traffic",
        },
        "ftp_bruteforcer": {
            "indicators": [
                ("login_count", r"15"),
                ("credential_count", r"10"),
            ],
            "attack_type": "brute_force",
        },
        "ftp_path_traversal": {
            "indicators": [
                ("command", r"CWD \.\.|CWD /\."),
                ("path", r"\.\."),
            ],
            "attack_type": "directory_traversal",
        },
        "ftp_anonymous_scan": {
            "indicators": [
                ("command", r"USER anonymous"),
                ("command", r"USER ftp"),
            ],
            "attack_type": "credential_access",
        },
        "ftp_data_exfil": {
            "indicators": [
                ("command", r"RETR"),
                ("path", r"\.(sql|dump|backup|xlsx|xls|csv|pem|key|cert)"),
            ],
            "attack_type": "data_exfiltration",
        },
        "ftp_payload_upload": {
            "indicators": [
                ("command", r"STOR"),
                ("path", r"\.(exe|dll|bat|ps1|php|asp|jsp)"),
            ],
            "attack_type": "payload_delivery",
        },
    }

    def __init__(self):
        self._regex_cache = {}

    def detect(self, session: dict) -> list[str]:
        detected = []
        actions = self._get_actions(session)
        for tool_name, sig in self.SIGNATURES.items():
            score = 0
            max_score = len(sig["indicators"]) * 2
            for indicator_type, pattern in sig["indicators"]:
                for action in actions:
                    action_data = action.get("data", {})
                    if indicator_type == "user_agent":
                        ua = action_data.get("user_agent", "")
                        if self._match(pattern, ua):
                            score += 2
                    elif indicator_type == "path":
                        path = action_data.get("path", "")
                        if self._match(pattern, path):
                            score += 2
                    elif indicator_type == "command":
                        cmd = action_data.get("command", "") or action_data.get(
                            "cmd", ""
                        )
                        if self._match(pattern, cmd):
                            score += 2
                    elif indicator_type == "payload":
                        body = action_data.get("body", "") or action_data.get(
                            "payload", ""
                        )
                        if self._match(pattern, body):
                            score += 2
                    elif indicator_type == "query_params":
                        query = json.dumps(action_data.get("query_params", {}))
                        if self._match(pattern, query):
                            score += 1
                    elif indicator_type == "http_query":
                        query = action_data.get("query", "") or action_data.get(
                            "query_string", ""
                        )
                        if self._match(pattern, query):
                            score += 2
                    elif indicator_type == "http_header":
                        raw = action.get("raw", "")
                        if self._match(pattern, raw):
                            score += 2
                    elif indicator_type == "src_port":
                        port = action_data.get("src_port", "")
                        if self._match(str(pattern), str(port)):
                            score += 2
                    elif indicator_type == "event_type":
                        at = action.get("type", "")
                        if self._match(pattern, at):
                            score += 2
                    elif indicator_type == "connection_order":
                        if action.get("type") == "connection" and len(actions) >= 3:
                            sources = set(
                                a.get("data", {}).get("src_port", 0)
                                for a in actions
                                if a.get("type") == "connection"
                            )
                            if len(sources) >= 3:
                                score += 2
                    elif indicator_type == "path_404_ratio":
                        if len(actions) >= 10:
                            not_found = sum(
                                1
                                for a in actions
                                if a.get("type") == "http_response"
                                and action_data.get("status") in (404, 403)
                            )
                            if not_found / len(actions) > 0.5:
                                score += 2
                    elif indicator_type == "login_count":
                        threshold = int(pattern)
                        login_actions = [
                            a for a in actions if a.get("type") in ("auth", "login")
                        ]
                        if len(login_actions) >= threshold:
                            score += 2
                    elif indicator_type == "login_failure_ratio":
                        auth_actions = [
                            a for a in actions if a.get("type") in ("auth", "login")
                        ]
                        if auth_actions:
                            failures = sum(
                                1
                                for a in auth_actions
                                if not action_data.get("success", False)
                            )
                            if failures / len(auth_actions) > 0.8:
                                score += 2
                    elif indicator_type == "credential_count":
                        threshold = int(pattern)
                        creds = session.get("credentials_captured", [])
                        if len(creds) >= threshold:
                            score += 2
            if max_score > 0 and score >= max_score * 0.4:
                detected.append(tool_name)
        return detected

    def _match(self, pattern: str, text: str) -> bool:
        import re

        if not isinstance(text, str):
            text = str(text) if text is not None else ""
        if pattern not in self._regex_cache:
            self._regex_cache[pattern] = re.compile(pattern, re.I)
        return bool(self._regex_cache[pattern].search(text))

    def _get_actions(self, session: dict) -> list:
        if session.get("actions_compressed"):
            try:
                return json.loads(
                    gzip.decompress(session["actions_compressed"]).decode()
                )
            except Exception:
                return []
        if session.get("actions"):
            return session["actions"]
        return []


class BehaviourClassifier:
    """Classifies complete attack sessions into behavioural profiles.

    Honeypot-agnostic — uses action types, commands, credentials, file ops.
    """

    ACTION_TO_PHASE = {
        "connection": "reconnaissance",
        "probe": "reconnaissance",
        "scan": "reconnaissance",
        "negotiation": "reconnaissance",
        "login_attempt": "credential_access",
        "login_failure": "credential_access",
        "login_success": "initial_access",
        "auth_attempt": "credential_access",
        "credential_capture": "credential_access",
        "command": "execution",
        "keystroke": "execution",
        "query": "execution",
        "request": "discovery",
        "enumeration": "discovery",
        "config_access": "discovery",
        "file_access": "collection",
        "file_download": "collection",
        "file_upload": "collection",
        "data_exfil": "exfiltration",
        "c2_beacon": "command_and_control",
        "lateral_move": "lateral_movement",
        "privilege_escalation": "privilege_escalation",
        "persistence": "persistence",
        "exploit": "execution",
        "payload_delivery": "execution",
        "file_delete": "defense_evasion",
        "named_pipe": "lateral_movement",
        "disconnection": "impact",
        "error": "unknown",
        "response": "unknown",
    }

    PHASE_ORDER = [
        "reconnaissance", "resource_development", "initial_access",
        "execution", "persistence", "privilege_escalation",
        "defense_evasion", "credential_access", "discovery",
        "lateral_movement", "collection", "command_and_control",
        "exfiltration", "impact",
    ]

    DISCOVERY_COMMANDS = {
        "whoami", "id", "uname", "hostname", "ip", "ifconfig",
        "netstat", "ss", "ps", "top", "env", "set", "pwd",
        "ls", "find", "cat", "df", "mount", "last",
        "w", "who", "users", "groups", "getent",
    }

    PERSISTENCE_COMMANDS = {
        "crontab", "at", "systemctl", "service", "chkconfig",
        "update-rc.d", "rc.local", "ssh-keygen", "authorized_keys",
        "nohup", "screen", "tmux",
    }

    LATERAL_COMMANDS = {
        "ssh", "scp", "rsync", "telnet", "nc", "ncat",
        "socat", "smbclient", "mosh", "rdesktop", "xfreerdp",
    }

    DEFENSE_EVASION_COMMANDS = {
        "history -c", "shred", "wipe", "rm -rf", "kill -9",
        "chmod", "chattr", "unlink", "logrotate", "syslog",
    }

    COLLECTION_COMMANDS = {
        "wget", "curl", "scp", "rsync", "tar", "gzip",
        "zip", "base64", "dd", "cp", "mv",
    }

    PRIVILEGE_COMMANDS = {
        "sudo", "su", "chmod", "chown", "passwd",
        "usermod", "groupmod", "visudo",
    }

    def classify(self, session: dict) -> dict:
        actions = self._get_actions(session)
        if not actions:
            return self._empty_profile()

        commands = session.get("commands_list", [])
        if isinstance(commands, str):
            try:
                commands = json.loads(commands)
            except Exception:
                commands = []

        phase_counts = self._count_phases(actions)
        phase_timeline = self._build_phase_timeline(actions, commands)
        behaviours = self._identify_behaviours(actions, commands, session)

        primary = self._determine_primary(behaviours, phase_counts)
        secondary = self._determine_secondary(behaviours, phase_counts, primary.get("id", ""))
        observed = self._collect_observed_activities(actions, commands)
        confidence = self._calculate_confidence(actions, phase_counts, behaviours, session)
        risk = self._calculate_risk(behaviours, phase_counts, session)

        explainability = self._build_explainability(
            primary, behaviours, phase_counts, confidence, risk, session, actions, commands
        )
        return {
            "primary_behaviour": primary,
            "secondary_behaviours": secondary,
            "observed_activities": observed,
            "attack_progression": phase_timeline,
            "mitre_phases": list(dict.fromkeys(p["phase"] for p in phase_timeline if p["phase"] != "unknown")),
            "risk": risk,
            "confidence": round(confidence, 1),
            "threat_summary": self._generate_threat_summary(behaviours, primary, risk, confidence),
            "evidence": self._collect_key_evidence(actions, commands, session),
            "tools_classified": self._classify_tools(session.get("tools_detected", []), actions),
            "explainability": explainability,
        }

    def classify_for_backfill(self, actions: list, commands: list, tools: list, credentials: list) -> dict:
        session = {
            "actions": actions,
            "commands_list": commands,
            "tools_detected": tools,
            "credentials_captured": credentials,
        }
        return self.classify(session)

    def _empty_profile(self) -> dict:
        return {
            "primary_behaviour": {"id": "unknown", "label": "Unknown", "phase": "unknown"},
            "secondary_behaviours": [],
            "observed_activities": [],
            "attack_progression": [],
            "mitre_phases": [],
            "risk": "info",
            "confidence": 0.0,
            "threat_summary": "No behaviour data available.",
            "evidence": {"commands": [], "credentials": [], "files": [], "urls": [], "key_findings": []},
            "tools_classified": {"primary_tool": None, "supporting_tools": []},
            "explainability": {},
        }

    def _get_actions(self, session: dict) -> list:
        if session.get("actions"):
            return session["actions"]
        if session.get("actions_compressed"):
            try:
                return json.loads(gzip.decompress(session["actions_compressed"]).decode())
            except Exception:
                return []
        return []

    def _count_phases(self, actions: list) -> dict:
        counts: dict = {}
        for action in actions:
            atype = action.get("type", action.get("action_type", "unknown"))
            phase = self.ACTION_TO_PHASE.get(atype, "unknown")
            counts[phase] = counts.get(phase, 0) + 1
        return counts

    def _build_phase_timeline(self, actions: list, commands: list) -> list:
        timeline: list = []
        seen_phases: set = set()
        cmd_set = set(c.lower().split()[0] if c and isinstance(c, str) else "" for c in commands)
        cmd_set.discard("")

        for i, action in enumerate(actions):
            atype = action.get("type", action.get("action_type", "unknown"))
            phase = self.ACTION_TO_PHASE.get(atype, "unknown")
            ts = action.get("ts", action.get("timestamp", ""))
            raw = action.get("raw", action.get("data", {}).get("command", ""))
            evidence = raw[:200] if raw else atype

            if phase not in seen_phases:
                seen_phases.add(phase)
                if phase != "unknown":
                    timeline.append({
                        "order": len(timeline) + 1,
                        "phase": phase,
                        "trigger": atype,
                        "timestamp": str(ts) if ts else "",
                        "evidence": evidence,
                    })

        cmd_behaviours = self._classify_commands(commands)
        for cb in cmd_behaviours:
            phase = cb.get("phase", "execution")
            if phase not in seen_phases:
                seen_phases.add(phase)
                timeline.append({
                    "order": len(timeline) + 1,
                    "phase": phase,
                    "trigger": f"command:{cb.get('command', '')}",
                    "timestamp": "",
                    "evidence": cb.get("command", ""),
                })

        return timeline

    def _classify_commands(self, commands: list) -> list:
        results = []
        for cmd in commands:
            if not isinstance(cmd, str):
                continue
            cmd_lower = cmd.strip().lower()
            parts = cmd_lower.split()
            base = parts[0] if parts else ""

            if base in self.DISCOVERY_COMMANDS:
                results.append({"command": cmd[:200], "phase": "discovery", "category": "discovery"})
            elif base in self.PERSISTENCE_COMMANDS:
                results.append({"command": cmd[:200], "phase": "persistence", "category": "persistence"})
            elif base in self.LATERAL_COMMANDS:
                results.append({"command": cmd[:200], "phase": "lateral_movement", "category": "lateral_movement"})
            elif base in self.DEFENSE_EVASION_COMMANDS or any(kw in cmd_lower for kw in ["clear", "history", "shred", "wipe"]):
                results.append({"command": cmd[:200], "phase": "defense_evasion", "category": "defense_evasion"})
            elif base in self.COLLECTION_COMMANDS:
                results.append({"command": cmd[:200], "phase": "collection", "category": "collection"})
            elif base in self.PRIVILEGE_COMMANDS:
                results.append({"command": cmd[:200], "phase": "privilege_escalation", "category": "privilege_escalation"})
            elif base in {"python", "perl", "ruby", "php", "node", "powershell", "wmic", "cscript", "wscript", "mshta"}:
                results.append({"command": cmd[:200], "phase": "execution", "category": "script_execution"})
        return results

    def _identify_behaviours(self, actions: list, commands: list, session: dict) -> list:
        phase_counts = self._count_phases(actions)
        cmd_classes = self._classify_commands(commands)
        behaviours = []

        behaviour_registry = {
            "port_scanning": {"label": "Port Scanning", "phase": "reconnaissance"},
            "service_enumeration": {"label": "Service Enumeration", "phase": "reconnaissance"},
            "brute_force": {"label": "Brute Force Authentication", "phase": "credential_access"},
            "password_guessing": {"label": "Password Guessing", "phase": "credential_access"},
            "credential_stuffing": {"label": "Credential Stuffing", "phase": "credential_access"},
            "interactive_login": {"label": "Interactive Login", "phase": "initial_access"},
            "shell_execution": {"label": "Interactive Shell", "phase": "execution"},
            "command_execution": {"label": "Command Execution", "phase": "execution"},
            "script_execution": {"label": "Script Execution", "phase": "execution"},
            "sql_execution": {"label": "Database Query Execution", "phase": "execution"},
            "directory_enumeration": {"label": "Directory Enumeration", "phase": "discovery"},
            "environment_discovery": {"label": "Environment Discovery", "phase": "discovery"},
            "file_access": {"label": "File Access", "phase": "collection"},
            "file_download": {"label": "File Download", "phase": "collection"},
            "file_upload": {"label": "File Upload", "phase": "collection"},
            "data_exfiltration": {"label": "Data Exfiltration", "phase": "exfiltration"},
            "lateral_movement": {"label": "Lateral Movement", "phase": "lateral_movement"},
            "privilege_escalation": {"label": "Privilege Escalation", "phase": "privilege_escalation"},
            "persistence": {"label": "Persistence Attempt", "phase": "persistence"},
            "defense_evasion": {"label": "Defense Evasion", "phase": "defense_evasion"},
            "reconnaissance": {"label": "Reconnaissance", "phase": "reconnaissance"},
            "credential_capture": {"label": "Credential Capture", "phase": "credential_access"},
            "c2_beaconing": {"label": "C2 Beaconing", "phase": "command_and_control"},
        }

        # Check action types
        action_types = set(a.get("type", "") for a in actions)
        if "connection" in action_types or "probe" in action_types or "scan" in action_types:
            behaviours.append(self._behaviour_entry("reconnaissance", behaviour_registry, actions))

        has_login_attempt = "login_attempt" in action_types or "login_failure" in action_types
        has_login_success = "login_success" in action_types

        if has_login_attempt:
            failures = sum(1 for a in actions if a.get("type") in ("login_attempt", "login_failure"))
            successes = sum(1 for a in actions if a.get("type") == "login_success")
            if failures > 5:
                behaviours.append(self._behaviour_entry("brute_force", behaviour_registry, actions))
            elif failures > 0:
                behaviours.append(self._behaviour_entry("password_guessing", behaviour_registry, actions))
            if successes > 0:
                behaviours.append(self._behaviour_entry("interactive_login", behaviour_registry, actions))

        if "command" in action_types or len(commands) > 0:
            behaviours.append(self._behaviour_entry("shell_execution", behaviour_registry, actions))

        # Check command classifications
        cmd_phases = set(c["phase"] for c in cmd_classes)
        cmd_categories = set(c["category"] for c in cmd_classes)

        if "discovery" in cmd_phases:
            behaviours.append(self._behaviour_entry("environment_discovery", behaviour_registry, actions))
        if "persistence" in cmd_phases:
            behaviours.append(self._behaviour_entry("persistence", behaviour_registry, actions))
        if "lateral_movement" in cmd_phases:
            behaviours.append(self._behaviour_entry("lateral_movement", behaviour_registry, actions))
        if "defense_evasion" in cmd_phases:
            behaviours.append(self._behaviour_entry("defense_evasion", behaviour_registry, actions))
        if "collection" in cmd_phases:
            behaviours.append(self._behaviour_entry("file_download", behaviour_registry, actions))
        if "privilege_escalation" in cmd_phases:
            behaviours.append(self._behaviour_entry("privilege_escalation", behaviour_registry, actions))
        if "script_execution" in cmd_categories:
            behaviours.append(self._behaviour_entry("script_execution", behaviour_registry, actions))

        if "file_download" in action_types:
            behaviours.append(self._behaviour_entry("file_download", behaviour_registry, actions))
        if "file_upload" in action_types:
            behaviours.append(self._behaviour_entry("file_upload", behaviour_registry, actions))
        if "data_exfil" in action_types:
            behaviours.append(self._behaviour_entry("data_exfiltration", behaviour_registry, actions))
        if "c2_beacon" in action_types or session.get("has_c2_beacon"):
            behaviours.append(self._behaviour_entry("c2_beaconing", behaviour_registry, actions))
        if "credential_capture" in action_types:
            behaviours.append(self._behaviour_entry("credential_capture", behaviour_registry, actions))
        if session.get("credentials_captured"):
            behaviours.append(self._behaviour_entry("credential_capture", behaviour_registry, actions))
        if "enumeration" in action_types:
            behaviours.append(self._behaviour_entry("directory_enumeration", behaviour_registry, actions))
            behaviours.append(self._behaviour_entry("service_enumeration", behaviour_registry, actions))
        if "query" in action_types:
            behaviours.append(self._behaviour_entry("sql_execution", behaviour_registry, actions))

        return behaviours

    def _behaviour_entry(self, behaviour_id: str, registry: dict, actions: list) -> dict:
        meta = registry.get(behaviour_id, {"label": behaviour_id, "phase": "unknown"})
        matching = [
            a for a in actions
            if a.get("type", "") in self._action_types_for_behaviour(behaviour_id)
        ]
        count = len(matching) if matching else 1
        return {
            "id": behaviour_id,
            "label": meta["label"],
            "phase": meta["phase"],
            "event_count": count,
            "confidence": min(count * 15, 95),
        }

    @staticmethod
    def _action_types_for_behaviour(behaviour_id: str) -> set:
        mapping = {
            "reconnaissance": {"connection", "probe", "scan", "negotiation"},
            "brute_force": {"login_attempt", "login_failure"},
            "password_guessing": {"login_attempt", "login_failure"},
            "interactive_login": {"login_success"},
            "shell_execution": {"command", "keystroke"},
            "command_execution": {"command"},
            "sql_execution": {"query"},
            "directory_enumeration": {"enumeration", "request"},
            "environment_discovery": {"request", "enumeration"},
            "file_access": {"file_access"},
            "file_download": {"file_download"},
            "file_upload": {"file_upload"},
            "data_exfiltration": {"data_exfil"},
            "c2_beaconing": {"c2_beacon"},
            "credential_capture": {"credential_capture", "auth_attempt"},
            "persistence": {"persistence"},
            "defense_evasion": {"file_delete"},
            "lateral_movement": {"lateral_move", "named_pipe"},
            "privilege_escalation": {"privilege_escalation"},
        }
        return mapping.get(behaviour_id, set())

    def _determine_primary(self, behaviours: list, phase_counts: dict) -> dict:
        if not behaviours:
            return {"id": "unknown", "label": "Unknown", "phase": "unknown"}

        scored = sorted(behaviours, key=lambda b: (b["confidence"] + b["event_count"]), reverse=True)

        if phase_counts.get("credential_access", 0) > 5:
            return {"id": "brute_force", "label": "Brute Force Authentication", "phase": "credential_access"}
        if phase_counts.get("exfiltration", 0) > 0:
            return {"id": "data_exfiltration", "label": "Data Exfiltration", "phase": "exfiltration"}
        if phase_counts.get("lateral_movement", 0) > 0:
            return {"id": "lateral_movement", "label": "Lateral Movement", "phase": "lateral_movement"}
        if phase_counts.get("collection", 0) > 2:
            return {"id": "file_theft", "label": "File Theft", "phase": "collection"}
        if phase_counts.get("execution", 0) > 5:
            return {"id": "interactive_intrusion", "label": "Interactive Intrusion", "phase": "execution"}
        if phase_counts.get("persistence", 0) > 0:
            return {"id": "persistence_attempt", "label": "Persistence Attempt", "phase": "persistence"}

        return {
            "id": scored[0]["id"],
            "label": scored[0]["label"],
            "phase": scored[0]["phase"],
        }

    def _determine_secondary(self, behaviours: list, phase_counts: dict, primary_id: str) -> list:
        return [
            {"id": b["id"], "label": b["label"], "phase": b["phase"], "confidence": b["confidence"]}
            for b in behaviours if b["id"] != primary_id
        ][:5]

    def _collect_observed_activities(self, actions: list, commands: list) -> list:
        activities = set()
        for a in actions:
            atype = a.get("type", "")
            if atype in ("command", "keystroke"):
                cmd = a.get("data", {}).get("command", "") or a.get("raw", "")
                if cmd:
                    activities.add(cmd[:150])
            elif atype in ("request",):
                path = a.get("data", {}).get("path", "") or a.get("raw", "")
                if path:
                    activities.add(f"HTTP {path[:150]}")
            elif atype == "query":
                q = a.get("data", {}).get("query", "") or a.get("raw", "")
                if q:
                    activities.add(f"SQL: {q[:150]}")
            elif atype == "file_download":
                fname = a.get("data", {}).get("filename", "")
                activities.add(f"Download: {fname}")
            elif atype == "file_upload":
                fname = a.get("data", {}).get("filename", "")
                activities.add(f"Upload: {fname}")
        for cmd in commands:
            if isinstance(cmd, str) and cmd.strip():
                activities.add(cmd[:150])
        return sorted(activities)[:30]

    def _calculate_confidence(self, actions: list, phase_counts: dict, behaviours: list, session: dict = None) -> float:
        total_actions = len(actions)
        if total_actions == 0:
            return 0.0
        if session is None:
            session = {}

        base = min(total_actions * 8, 50)
        phase_diversity = len(phase_counts) * 10
        behaviour_confidence = sum(b.get("confidence", 0) for b in behaviours) / max(len(behaviours), 1)
        behaviour_weight = behaviour_confidence * 0.2

        cmd_diversity = len(set(
            c.strip().lower().split()[0] for c in session.get("commands_list", [])
            if isinstance(c, str) and c.strip()
        ))
        cmd_score = min(cmd_diversity * 3, 15)

        tool_count = len(session.get("tools_detected", []))
        tool_score = min(tool_count * 5, 10)

        ioc_count = (
            session.get("credential_count", 0) * 0.5
            + session.get("file_transfers", 0) * 1
            + len(session.get("urls_accessed", [])) * 0.5
        )
        ioc_score = min(ioc_count, 10)

        raw = base + phase_diversity + behaviour_weight + cmd_score + tool_score + ioc_score
        return min(raw, 100)

    def _calculate_risk(self, behaviours: list, phase_counts: dict, session: dict) -> str:
        score = 0
        if session.get("has_c2_beacon"):
            score += 40
        if session.get("has_payloads"):
            score += 30
        if phase_counts.get("exfiltration", 0) > 0:
            score += 35
        if phase_counts.get("privilege_escalation", 0) > 0:
            score += 25
        if phase_counts.get("lateral_movement", 0) > 0:
            score += 25
        if phase_counts.get("persistence", 0) > 0:
            score += 20
        if phase_counts.get("credential_access", 0) > 10:
            score += 20
        if phase_counts.get("collection", 0) > 2:
            score += 15
        if phase_counts.get("execution", 0) > 5:
            score += 10

        cmd_count = session.get("command_count", 0)
        if cmd_count > 20:
            score += 10
        elif cmd_count > 10:
            score += 5

        if score >= 60:
            return "critical"
        elif score >= 40:
            return "high"
        elif score >= 20:
            return "medium"
        elif score >= 10:
            return "low"
        return "info"

    def _generate_threat_summary(self, behaviours: list, primary: dict, risk: str, confidence: float) -> str:
        if not behaviours:
            return "Session with no detected malicious behaviour."
        parts = []
        parts.append(f"Attacker engaged in {primary.get('label', 'unknown activity').lower()} "
                      f"({primary.get('phase', 'unknown').replace('_', ' ')})")
        secondary_labels = [b["label"] for b in behaviours if b["id"] != primary.get("id")]
        if secondary_labels:
            parts.append(f"with additional behaviours: {', '.join(secondary_labels[:3])}.")
        else:
            parts.append(".")
        parts.append(f"Risk assessed as {risk.upper()} with {confidence:.0f}% confidence.")
        return " ".join(parts)

    def _build_explainability(
        self, primary: dict, behaviours: list, phase_counts: dict,
        confidence: float, risk: str, session: dict,
        actions: list, commands: list,
    ) -> dict:
        factors = []
        risk_factors = []

        if not behaviours:
            return {
                "why_primary": "No behaviours detected — session has insufficient action data.",
                "confidence_breakdown": {"total": 0.0},
                "key_factors": [],
                "risk_factors": [],
            }

        total_actions = len(actions)
        phase_names = [p for p, c in phase_counts.items() if c > 0]
        dominant_phase = max(phase_counts, key=phase_counts.get) if phase_counts else "unknown"

        factors.append(
            f"Total of {total_actions} action(s) across {len(phase_names)} MITRE phase(s)"
        )
        factors.append(
            f"Dominant phase: {dominant_phase} ({phase_counts.get(dominant_phase, 0)} events)"
        )

        if primary.get("id") != "unknown":
            matching = [b for b in behaviours if b["id"] == primary["id"]]
            if matching:
                factors.append(
                    f"Primary behaviour '{primary['label']}' selected — "
                    f"phase '{primary['phase']}' with {matching[0]['event_count']} event(s), "
                    f"behaviour confidence {matching[0]['confidence']}%"
                )

        secondary = [b for b in behaviours if b["id"] != primary.get("id")]
        if secondary:
            factors.append(
                f"{len(secondary)} secondary behaviour(s) support the classification: "
                + ", ".join(f"'{b['label']}' ({b['confidence']}%)" for b in secondary[:3])
            )

        if phase_counts.get("credential_access", 0) > 5:
            risk_factors.append(
                f"Credential access volume {phase_counts['credential_access']} attempts (threshold 5)"
            )
        if session.get("has_c2_beacon"):
            risk_factors.append("C2 beacon signal detected in action stream")
        if session.get("has_payloads"):
            risk_factors.append("Payload delivery observed in session")
        if phase_counts.get("exfiltration", 0) > 0:
            risk_factors.append("Data exfiltration phase active")
        if phase_counts.get("privilege_escalation", 0) > 0:
            risk_factors.append("Privilege escalation phase active")
        if phase_counts.get("lateral_movement", 0) > 0:
            risk_factors.append("Lateral movement phase active")
        if phase_counts.get("persistence", 0) > 0:
            risk_factors.append("Persistence mechanism detected")

        cmd_count = len(commands)
        cred_count = session.get("credential_count", 0)
        file_count = session.get("file_transfers", 0)
        tool_count = len(session.get("tools_detected", []))
        if cmd_count > 10:
            risk_factors.append(f"High command volume ({cmd_count} commands)")
        if cred_count > 5:
            risk_factors.append(f"High credential volume ({cred_count} attempts)")
        if tool_count > 0:
            factors.append(f"{tool_count} tool(s) detected: {', '.join(session.get('tools_detected', []))}")
        if file_count > 0:
            factors.append(f"File transfers observed ({file_count})")

        conf_breakdown = self._explain_confidence(actions, phase_counts, behaviours, session)

        return {
            "why_primary": (
                f"Primary behaviour '{primary['label']}' (phase: {primary['phase']}) "
                f"was selected because the {dominant_phase} phase dominates with "
                f"{phase_counts.get(dominant_phase, 0)} events and "
                f"{len([b for b in behaviours if b['phase'] == dominant_phase])} "
                f"behaviour(s). " + (f"Confidence {confidence:.0f}% with {risk.upper()} risk."
                                     if primary.get("id") != "unknown"
                                     else "Insufficient data for reliable classification.")
            ),
            "confidence_breakdown": conf_breakdown,
            "key_factors": factors[:8],
            "risk_factors": risk_factors[:6],
        }

    def _explain_confidence(self, actions: list, phase_counts: dict, behaviours: list, session: dict) -> dict:
        total_actions = len(actions)
        action_score = min(total_actions * 8, 50)
        phase_score = len(phase_counts) * 10
        bc = sum(b.get("confidence", 0) for b in behaviours) / max(len(behaviours), 1)
        behaviour_score = round(bc * 0.2, 1)
        cmd_diversity = len(set(
            c.strip().lower().split()[0] for c in session.get("commands_list", [])
            if isinstance(c, str) and c.strip()
        ))
        cmd_score = min(cmd_diversity * 3, 15)
        tool_count = len(session.get("tools_detected", []))
        tool_score = min(tool_count * 5, 10)
        ioc_count = (
            session.get("credential_count", 0) * 0.5
            + session.get("file_transfers", 0) * 1
            + len(session.get("urls_accessed", [])) * 0.5
        )
        ioc_score = round(min(ioc_count, 10), 1)
        raw = action_score + phase_score + behaviour_score + cmd_score + tool_score + ioc_score
        total = round(min(raw, 100), 1)
        return {
            "action_count_score": action_score,
            "phase_diversity_score": phase_score,
            "behaviour_consistency_score": behaviour_score,
            "command_diversity_score": cmd_score,
            "tool_evidence_score": tool_score,
            "ioc_evidence_score": ioc_score,
            "total": total,
        }

    def _collect_key_evidence(self, actions: list, commands: list, session: dict) -> dict:
        files = []
        urls = []
        creds_display = []
        key_findings = []

        for a in actions:
            d = a.get("data", {})
            atype = a.get("type", "")
            if atype in ("file_download", "file_upload") and d.get("filename"):
                files.append(d["filename"])
            if atype == "request" and d.get("path"):
                urls.append(d["path"])
            if atype == "credential_capture":
                c = {"username": d.get("username", ""), "password": d.get("password", "")}
                creds_display.append(c)

        raw_creds = session.get("credentials_captured", [])
        if isinstance(raw_creds, list):
            for c in raw_creds:
                if isinstance(c, dict) and c.get("username"):
                    creds_display.append(c)

        if session.get("has_c2_beacon"):
            key_findings.append("C2 beaconing detected")
        if session.get("has_payloads"):
            key_findings.append("Payload delivery observed")
        if session.get("is_malicious"):
            key_findings.append("Malicious indicators detected in actions")
        if session.get("credential_count", 0) > 5:
            key_findings.append(f"High credential volume ({session['credential_count']} attempts)")
        if commands and len(commands) > 10:
            key_findings.append(f"Extensive command execution ({len(commands)} commands)")

        return {
            "commands": commands[:50],
            "credentials": creds_display[:20],
            "files": list(set(files))[:20],
            "urls": list(set(urls))[:20],
            "key_findings": key_findings,
        }

    def _classify_tools(self, tools_detected: list, actions: list) -> dict:
        if isinstance(tools_detected, str):
            try:
                tools_detected = json.loads(tools_detected)
            except Exception:
                tools_detected = []
        if not tools_detected:
            return {"primary_tool": None, "supporting_tools": []}

        known_tools = {
            "nmap": "reconnaissance", "masscan": "reconnaissance", "zmap": "reconnaissance",
            "gobuster": "reconnaissance", "dirb": "reconnaissance", "nikto": "reconnaissance",
            "wpscan": "reconnaissance", "acunetix": "reconnaissance",
            "hydra": "credential_access", "hydra_ssh": "credential_access",
            "sqlmap": "execution",
            "metasploit": "execution", "cobalt_strike": "execution",
            "burpsuite": "reconnaissance",
            "curl": "transfer", "wget": "transfer",
        }
        tool_cats = {}
        for tool in tools_detected:
            cat = known_tools.get(tool.lower(), "unknown")
            tool_cats[tool] = cat

        primary = tools_detected[0] if tools_detected else None
        supporting = [t for t in tools_detected if t != primary]

        return {
            "primary_tool": primary,
            "supporting_tools": supporting,
            "tool_categories": tool_cats,
        }


class SessionRecorder:
    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._pg: Optional[asyncpg.Pool] = None
        self._active_sessions: dict[str, dict] = {}
        self._tool_detector = ToolDetector()
        self._behaviour_classifier = BehaviourClassifier()
        self._action_buffers: dict[str, list] = {}
        self._last_flush = datetime.min.replace(tzinfo=timezone.utc)
        from pipeline.investigation_threshold_engine import InvestigationThresholdEngine
        self._threshold_engine = InvestigationThresholdEngine()

    def _add_behavior(self, session: dict, behavior: str):
        behaviors = session.setdefault("observed_behaviors", [])
        if behavior not in behaviors:
            behaviors.append(behavior)

    def _add_mitre_phase(self, session: dict, phase: str):
        phases = session.setdefault("mitre_phases", [])
        if phase not in phases:
            phases.append(phase)

    def _track_command_behavior(self, session: dict, cmd: str):
        if not cmd or not isinstance(cmd, str):
            return
        cmd_lower = cmd.strip().lower()
        parts = cmd_lower.split()
        base = parts[0] if parts else ""

        discovery_commands = {
            "whoami", "id", "uname", "hostname", "ip", "ifconfig",
            "netstat", "ss", "ps", "top", "env", "set", "pwd",
            "ls", "find", "df", "mount", "last", "w", "who",
            "users", "groups", "getent", "cat",
        }
        persistence_commands = {
            "crontab", "at", "systemctl", "service", "chkconfig",
            "update-rc.d", "rc.local", "ssh-keygen", "authorized_keys",
            "nohup", "screen", "tmux",
        }
        lateral_commands = {
            "ssh", "scp", "rsync", "telnet", "nc", "ncat",
            "socat", "smbclient", "mosh",
        }
        privesc_commands = {
            "sudo", "su", "chmod", "chown", "passwd",
            "usermod", "groupmod", "visudo",
        }
        evasion_keywords = {"clear", "history", "shred", "wipe", "kill"}
        collection_commands = {"wget", "curl", "tar", "gzip", "zip", "base64", "dd"}

        if base in discovery_commands:
            self._add_behavior(session, "environment_discovery")
            self._add_mitre_phase(session, "discovery")
        if base in persistence_commands:
            self._add_behavior(session, "persistence")
            self._add_mitre_phase(session, "persistence")
            session["has_persistence"] = True
        if base in lateral_commands:
            self._add_behavior(session, "lateral_movement")
            self._add_mitre_phase(session, "lateral_movement")
        if base in privesc_commands:
            self._add_behavior(session, "privilege_escalation")
            self._add_mitre_phase(session, "privilege_escalation")
            session["has_privesc"] = True
        if any(kw in cmd_lower for kw in evasion_keywords):
            self._add_behavior(session, "defense_evasion")
            self._add_mitre_phase(session, "defense_evasion")
        if base in collection_commands:
            self._add_behavior(session, "file_access")
            self._add_mitre_phase(session, "collection")
        if base in {"python", "perl", "ruby", "php", "node", "powershell", "wmic", "cscript", "wscript", "mshta"}:
            self._add_behavior(session, "script_execution")
            self._add_mitre_phase(session, "execution")
        if base in {"kubectl", "docker", "podman", "helm"}:
            self._add_behavior(session, "lateral_movement")
            self._add_mitre_phase(session, "execution")
        if base in {"vssadmin", "wmic", "bcdedit", "wevtutil", "schtasks"}:
            self._add_behavior(session, "defense_evasion")
            self._add_mitre_phase(session, "defense_evasion")
        if base in {"mysql", "psql", "sqlite3", "sqlcmd", "mssql"}:
            self._add_behavior(session, "sql_execution")
            self._add_mitre_phase(session, "execution")

    def _publish_investigation(self, session: dict):
        session["duration"] = (
            (session["end_time"] - session["start_time"]).total_seconds()
            if session["end_time"] and session["start_time"]
            else 0
        )
        session["anomaly_score"] = session.get("anomaly_score", 0.0)
        session["confidence"] = 1.0 if session.get("is_malicious") else 0.0

        tools = session.get("tools_detected", [])
        if "filezilla" in tools or any(t in tools for t in ("curl", "wget", "python_ftplib")):
            pass

        result = self._threshold_engine.evaluate(session)
        inv_id = str(uuid.uuid4())

        investigation_data = {
            "investigation_id": inv_id,
            "session_id": session["session_id"],
            "src_ip": session["src_ip"],
            "honeypot": session["honeypot"],
            "level": result["level"],
            "risk": result["risk"],
            "score": result["score"],
            "confidence": result["confidence"],
            "primary_behavior": result["primary_behavior"] or "",
            "observed_behaviors": json.dumps(result["observed_behaviors"]),
            "commands_executed": result["commands_executed"],
            "credentials_captured": result["credentials_captured"],
            "file_transfers": result["file_transfers"],
            "evidence_count": result["evidence_count"],
            "interaction_depth": result["interaction_depth"],
            "behavior_diversity": result["behavior_diversity"],
            "mitre_coverage": result["mitre_coverage"],
            "tool_diversity": result["tool_diversity"],
            "session_duration": str(result["session_duration"]),
            "anomaly_score": str(result["anomaly_score"]),
            "tools_detected": json.dumps(tools),
            "mitre_phases": json.dumps(session.get("mitre_phases", [])),
            "threat_summary": result["threat_summary"],
            "explainability": json.dumps(result["explainability"]),
            "evidence_summary": json.dumps(result["evidence_summary"]),
            "origin": session.get("origin", "unknown"),
            "start_time": session["start_time"].isoformat(),
            "end_time": session["end_time"].isoformat() if session["end_time"] else "",
        }

        if self._redis:
            try:
                asyncio.ensure_future(
                    self._redis.xadd(
                        "honeypot:investigations",
                        investigation_data,
                        maxlen=10000,
                    )
                )
            except Exception as e:
                logger.warning("Failed to publish investigation: %s", e)

    @staticmethod
    def _has_attacker_interaction(session: dict) -> bool:
        return bool(
            session.get("command_count", 0) > 0
            or session.get("credential_count", 0) > 0
            or session.get("keystroke_count", 0) > 0
            or session.get("file_transfers", 0) > 0
            or session.get("has_payloads")
            or session.get("has_c2_beacon")
            or len(session.get("queries_executed", [])) > 0
        )

    @staticmethod
    def _behaviour_to_attack_type(behaviour_id: str, phase: str, session: dict) -> str:
        mapping = {
            "brute_force": "brute_force",
            "password_guessing": "brute_force",
            "credential_stuffing": "credential_stuffing",
            "interactive_login": "interactive_access",
            "shell_execution": "interactive_intrusion",
            "command_execution": "remote_execution",
            "script_execution": "code_execution",
            "sql_execution": "sql_injection",
            "data_exfiltration": "data_exfiltration",
            "c2_beaconing": "c2_beacon",
            "lateral_movement": "lateral_movement",
            "privilege_escalation": "privilege_escalation",
            "persistence": "persistence",
            "persistence_attempt": "persistence",
            "defense_evasion": "defense_evasion",
            "reconnaissance": "reconnaissance",
            "port_scanning": "port_scan",
            "service_enumeration": "vulnerability_scan",
            "directory_enumeration": "directory_traversal",
            "environment_discovery": "reconnaissance",
            "file_access": "data_theft",
            "file_download": "payload_delivery",
            "file_upload": "malicious_upload",
            "credential_capture": "credential_theft",
            "interactive_intrusion": "interactive_intrusion",
            "file_theft": "data_theft",
            "unknown": "suspicious_activity",
        }
        at = mapping.get(behaviour_id)
        if at:
            return at
        if phase == "execution":
            if session.get("command_count", 0) > 5:
                return "interactive_intrusion"
            if session.get("credential_count", 0) > 0:
                return "authenticated_access"
            return "remote_execution"
        if phase in ("credential_access", "initial_access"):
            return "unauthorized_access"
        return phase.replace("_", "_")

    async def connect(self):
        self._redis = aioredis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True,
        )
        self._pg = await asyncpg.create_pool(PG_DSN, min_size=2, max_size=5)
        await self._ensure_consumer_group()

    async def _ensure_consumer_group(self):
        try:
            await self._redis.xgroup_create(
                SESSION_ACTIONS_STREAM, CONSUMER_GROUP, mkstream=True
            )
        except aioredis.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                logger.warning("Consumer group error: %s", e)

    async def process_streams(self):
        await self.connect()
        consumer_name = f"recorder-{os.getpid()}"
        logger.info(
            "Session recorder listening on %s (group=%s, consumer=%s)",
            SESSION_ACTIONS_STREAM, CONSUMER_GROUP, consumer_name,
        )

        while True:
            try:
                results = await self._redis.xreadgroup(
                    CONSUMER_GROUP,
                    consumer_name,
                    {SESSION_ACTIONS_STREAM: ">"},
                    count=100,
                    block=2000,
                )

                if results:
                    for _stream_name, messages in results:
                        for msg_id, msg_data in messages:
                            await self._process_action(None, msg_id, msg_data)
                            await self._redis.xack(
                                SESSION_ACTIONS_STREAM, CONSUMER_GROUP, msg_id
                            )

                await self._flush_completed()

                if datetime.now(timezone.utc) - self._last_flush > timedelta(
                    seconds=FLUSH_INTERVAL
                ):
                    await self._flush_all()
                    self._last_flush = datetime.now(timezone.utc)

            except aioredis.ResponseError as e:
                if "NOGROUP" in str(e):
                    await self._ensure_consumer_group()
                else:
                    logger.error(f"Redis error in session recorder: {e}")
                await asyncio.sleep(1)
            except Exception as e:
                logger.error(f"Session recorder error: {e}", exc_info=True)
                await asyncio.sleep(2)

    async def _process_action(self, _stream_key: str | None, msg_id: str, msg_data: dict):
        try:
            event = deserialize_event(msg_data)
            session_id = event.get("session_id", "")
            if not session_id:
                return

            if session_id not in self._active_sessions:
                self._init_session(session_id, event)

            session = self._active_sessions[session_id]
            self._append_action(session, event)
            SESSION_ACTIONS.labels(honeypot=event.get("honeypot", "unknown")).inc()

            if session_id not in self._action_buffers:
                self._action_buffers[session_id] = []
            self._action_buffers[session_id].append(event)

            action_type = event.get("action_type", "")

            if action_type == "disconnection":
                session["end_time"] = datetime.now(timezone.utc)
                await self._save_session(session_id)
                return

            if action_type in ("command", "command_failed"):
                cmd = event.get("data", {}).get(
                    "command",
                    event.get("data", {}).get(
                        "input",
                        event.get("data", {}).get("message", event.get("raw", "")),
                    ),
                )
                if cmd not in session["commands_list"]:
                    session["commands_list"].append(cmd)
                session["command_count"] += 1
                self._track_command_behavior(session, cmd)

            if action_type in ("keystroke",):
                session["keystroke_count"] += 1

            if action_type in ("file_download", "file_upload"):
                session["file_transfers"] += 1
                fname = event.get("data", {}).get("filename", "")
                if fname and fname not in session.get("files_accessed", []):
                    session.setdefault("files_accessed", []).append(fname)
                if action_type == "file_download":
                    session["file_downloads"] += 1
                else:
                    session["file_uploads"] += 1
                self._add_behavior(session, "file_access")

            if action_type in ("login_attempt", "login_success", "login_failure"):
                data_field = event.get("data", {})
                if not isinstance(data_field, dict):
                    data_field = {}
                username = data_field.get("username", "") or event.get("username", "")
                password = data_field.get("password", "") or event.get("password", "")
                cred = {
                    "username": username,
                    "password": password,
                    "timestamp": event.get("action_ts", "")
                    or event.get("timestamp", ""),
                    "success": action_type == "login_success",
                }
                session.setdefault("credentials_captured", []).append(cred)
                session["credential_count"] += 1
                if action_type == "login_success":
                    session["login_success"] = True
                    self._add_behavior(session, "interactive_login")
                elif action_type == "login_failure":
                    if session["credential_count"] > 5:
                        self._add_behavior(session, "brute_force")
                    else:
                        self._add_behavior(session, "password_guessing")

            if action_type in ("query",):
                q = event.get("data", {}).get("query", "")
                if q and q not in session.get("queries_executed", []):
                    session.setdefault("queries_executed", []).append(q)

            if action_type == "request":
                url = event.get("data", {}).get("path", "")
                if url and url not in session.get("urls_accessed", []):
                    session.setdefault("urls_accessed", []).append(url)

            session["action_count"] += 1

            if len(self._action_buffers[session_id]) >= BATCH_SIZE:
                await self._save_session(session_id)

        except Exception as e:
            logger.error(f"Failed to process session action: {e}")

    def _init_session(self, session_id: str, event: dict):
        now = datetime.now(timezone.utc)
        ts_str = event.get("action_ts", now.isoformat())
        try:
            start_ts = datetime.fromisoformat(ts_str)
        except (ValueError, TypeError):
            start_ts = now
        src_ip = event.get("src_ip", "0.0.0.0")
        origin_str = event.get("origin", "unknown")
        try:
            origin = TelemetryOrigin(origin_str)
        except ValueError:
            origin = TelemetryOrigin.SYSTEM
        self._active_sessions[session_id] = {
            "session_id": session_id,
            "honeypot": event.get("honeypot", "unknown"),
            "src_ip": src_ip,
            "src_port": int(event.get("src_port", 0) or 0),
            "origin": origin.value,
            "start_time": start_ts,
            "end_time": start_ts,
            "action_count": 0,
            "command_count": 0,
            "keystroke_count": 0,
            "file_transfers": 0,
            "credential_count": 0,
            "actions": [],
            "commands_list": [],
            "credentials_captured": [],
            "urls_accessed": [],
            "files_accessed": [],
            "queries_executed": [],
            "tools_detected": [],
            "tags": [],
            "is_malicious": False,
            "has_payloads": False,
            "has_c2_beacon": False,
            "behaviour_data": {},
            "observed_behaviors": [],
            "mitre_phases": [],
            "directories_visited": [],
            "file_downloads": 0,
            "file_uploads": 0,
            "login_success": False,
            "has_exploit": False,
            "has_data_exfil": False,
            "has_persistence": False,
            "has_privesc": False,
            "anomaly_score": 0.0,
            "confidence": 0.0,
            "duration": 0,
        }

    def _append_action(self, session: dict, event: dict):
        action = {
            "seq": session["action_count"] + 1,
            "ts": event.get("action_ts", datetime.now(timezone.utc).isoformat()),
            "type": event.get("action_type", "unknown"),
            "direction": event.get("direction", "inbound"),
            "data": event.get("data", {}),
            "raw": event.get("raw", ""),
        }
        session.setdefault("actions", []).append(action)
        session["end_time"] = datetime.now(timezone.utc)

    async def _save_session(self, session_id: str):
        if session_id not in self._active_sessions:
            return
        session = self._active_sessions[session_id]

        if not self._has_attacker_interaction(session):
            logger.debug(
                "Skipping idle session %s — no attacker interaction "
                "(cmds=%d, creds=%d, files=%d, payloads=%s)",
                session_id,
                session.get("command_count", 0),
                session.get("credential_count", 0),
                session.get("file_transfers", 0),
                session.get("has_payloads"),
            )
            self._action_buffers.pop(session_id, None)
            self._active_sessions.pop(session_id, None)
            return

        origin = TelemetryOrigin(session.get("origin", "system"))
        if origin.value not in ORIGIN_PRODUCES_INVESTIGATION:
            logger.debug(
                "Skipping investigation for session %s — origin=%s does not produce investigations",
                session_id, origin.value,
            )
            self._action_buffers.pop(session_id, None)
            self._active_sessions.pop(session_id, None)
            return

        self._publish_investigation(session)

        try:
            session["tools_detected"] = self._tool_detector.detect(session)
            for tool in session["tools_detected"]:
                if isinstance(tool, str):
                    SESSION_TOOL_DETECTIONS.labels(tool=tool).inc()

            behaviour_data = self._behaviour_classifier.classify(session)
            session["behaviour_data"] = behaviour_data

            pb = behaviour_data.get("primary_behaviour", {})
            tc = behaviour_data.get("tools_classified", {})
            session["attack_type"] = self._behaviour_to_attack_type(
                pb.get("id", ""), pb.get("phase", ""), session
            )
            session["tool_name"] = tc.get("primary_tool")

            malicious_keywords = [
                "exploit",
                "payload",
                "shell",
                "exec",
                "eval",
                "base64",
                "drop_table",
                "union_select",
                "etc_passwd",
            ]
            raw_text = json.dumps(session.get("actions", [])).lower()
            session["is_malicious"] = any(kw in raw_text for kw in malicious_keywords)
            session["has_c2_beacon"] = "c2_beacon" in [
                a.get("type") for a in session.get("actions", [])
            ]
            session["has_payloads"] = any(
                a.get("type") in ("file_upload", "payload_delivery")
                for a in session.get("actions", [])
            )

            actions_compressed = gzip.compress(
                json.dumps(session.get("actions", [])).encode()
            )

            severity = self._calc_severity(session)

            if not self._pg:
                return
            async with self._pg.acquire() as conn:
                attack_type = session.get("attack_type")
                tool_name = session.get("tool_name")
                attack_types = [attack_type] if attack_type else []
                behaviour_json = json.dumps(session.get("behaviour_data", {}))
                await conn.execute(
                    """INSERT INTO session_replays
                       (id, session_id, honeypot, src_ip, src_port,
                        start_time, end_time, duration,
                        action_count, command_count, keystroke_count,
                        file_transfers, credential_count,
                        actions_compressed, commands_list,
                        credentials_captured, urls_accessed,
                        files_accessed, queries_executed,
                        tools_detected, tags, severity,
                        is_malicious, has_payloads, has_c2_beacon, reprocessed,
                        created_at, updated_at,
                        attack_type, attack_types, tool_name,
                        behaviour_data, origin)
                       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
                               $14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,FALSE,NOW(),NOW(),
                               $26,$27::jsonb,$28,$29::jsonb,$30)
                       ON CONFLICT (session_id) DO UPDATE SET
                           end_time = EXCLUDED.end_time,
                           duration = EXCLUDED.duration,
                           action_count = EXCLUDED.action_count,
                           command_count = EXCLUDED.command_count,
                           keystroke_count = EXCLUDED.keystroke_count,
                           file_transfers = EXCLUDED.file_transfers,
                           credential_count = EXCLUDED.credential_count,
                           actions_compressed = EXCLUDED.actions_compressed,
                           commands_list = EXCLUDED.commands_list,
                           credentials_captured = EXCLUDED.credentials_captured,
                           urls_accessed = EXCLUDED.urls_accessed,
                           files_accessed = EXCLUDED.files_accessed,
                           queries_executed = EXCLUDED.queries_executed,
                           tools_detected = EXCLUDED.tools_detected,
                           tags = EXCLUDED.tags,
                           severity = EXCLUDED.severity,
                           is_malicious = EXCLUDED.is_malicious,
                           has_payloads = EXCLUDED.has_payloads,
                           has_c2_beacon = EXCLUDED.has_c2_beacon,
                           origin = COALESCE(EXCLUDED.origin, session_replays.origin),
                           attack_type = COALESCE(EXCLUDED.attack_type, session_replays.attack_type),
                           attack_types = EXCLUDED.attack_types,
                           tool_name = COALESCE(EXCLUDED.tool_name, session_replays.tool_name),
                           behaviour_data = COALESCE(session_replays.behaviour_data, EXCLUDED.behaviour_data, '{}'::jsonb),
                           updated_at = NOW()""",
                    str(uuid.uuid4()),
                    session["session_id"],
                    session["honeypot"],
                    session["src_ip"],
                    session["src_port"],
                    session["start_time"],
                    session["end_time"],
                    (session["end_time"] - session["start_time"]).total_seconds()
                    if session["end_time"] and session["start_time"]
                    else 0,
                    session["action_count"],
                    session["command_count"],
                    session["keystroke_count"],
                    session["file_transfers"],
                    session["credential_count"],
                    actions_compressed,
                    json.dumps(session.get("commands_list", [])),
                    json.dumps(session.get("credentials_captured", [])),
                    json.dumps(session.get("urls_accessed", [])),
                    json.dumps(session.get("files_accessed", [])),
                    json.dumps(session.get("queries_executed", [])),
                    json.dumps(session.get("tools_detected", [])),
                    json.dumps(session.get("tags", [])),
                    severity,
                    session["is_malicious"],
                    session["has_payloads"],
                    session["has_c2_beacon"],
                    attack_type,
                    json.dumps(attack_types),
                    tool_name,
                    behaviour_json,
                    session.get("origin", "unknown"),
                )

                # Also update attacker_profiles
                try:
                    tools_json = json.dumps(session.get("tools_detected", []))
                    tags_json = json.dumps(session.get("tags", []))
                    bd = session.get("behaviour_data", {})
                    beh_summary = {
                        "primary_behaviour": bd.get("primary_behaviour"),
                        "risk": bd.get("risk", "info"),
                        "confidence": bd.get("confidence", 0.0),
                        "threat_summary": bd.get("threat_summary", ""),
                        "mitre_phases": bd.get("mitre_phases", []),
                    }
                    beh_json = json.dumps(beh_summary)
                    await conn.execute(
                        """
                        INSERT INTO attacker_profiles
                        (id, ip, unique_honeypots, total_sessions, total_actions,
                         first_seen, last_seen, tools_detected, tags, behaviour_summary)
                        VALUES (gen_random_uuid(), $1, $2::jsonb, 1, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb)
                        ON CONFLICT (ip) DO UPDATE SET
                            unique_honeypots = COALESCE((
                                SELECT jsonb_agg(DISTINCT v)
                                FROM jsonb_array_elements_text(
                                    COALESCE(attacker_profiles.unique_honeypots, '[]'::jsonb) || $2::jsonb
                                ) AS v
                            ), '[]'::jsonb),
                            total_sessions = attacker_profiles.total_sessions + 1,
                            total_actions = attacker_profiles.total_actions + $3,
                            last_seen = GREATEST(attacker_profiles.last_seen, $5),
                            tools_detected = COALESCE((
                                SELECT jsonb_agg(DISTINCT v)
                                FROM jsonb_array_elements_text(
                                    COALESCE(attacker_profiles.tools_detected, '[]'::jsonb) || $6::jsonb
                                ) AS v
                            ), '[]'::jsonb),
                            behaviour_summary = EXCLUDED.behaviour_summary
                    """,
                        session["src_ip"],
                        json.dumps([session["honeypot"]]),
                        session["action_count"],
                        session["start_time"],
                        session["end_time"],
                        tools_json,
                        tags_json,
                        beh_json,
                    )
                except Exception as ap_err:
                    logger.warning(
                        f"Failed to update attacker profile for {session['src_ip']}: {ap_err}"
                    )

            self._action_buffers[session_id] = []

            src_ip = session.get("src_ip", "")
            if src_ip and self._redis:
                try:
                    await self._redis.delete(f"dossier:{src_ip}")
                except Exception:
                    pass

        except Exception as e:
            logger.exception("Failed to save session %s: %s", session_id, str(e))

    def _calc_severity(self, session: dict) -> str:
        score = 0
        if session.get("has_c2_beacon"):
            score += 40
        if session.get("has_payloads"):
            score += 30
        if session.get("credential_count", 0) > 5:
            score += 20
        elif session.get("credential_count", 0) > 0:
            score += 10
        if session.get("command_count", 0) > 10:
            score += 15
        if session.get("file_transfers", 0) > 0:
            score += 10
        if session.get("tools_detected"):
            score += len(session["tools_detected"]) * 5
        if session.get("keystroke_count", 0) > 100:
            score -= 5
        if score >= 60:
            return "critical"
        elif score >= 40:
            return "high"
        elif score >= 20:
            return "medium"
        elif score >= 10:
            return "low"
        return "info"

    async def _flush_completed(self):
        now = datetime.now(timezone.utc)
        expired = [
            sid
            for sid, s in self._active_sessions.items()
            if s["end_time"] and (now - s["end_time"]) > SESSION_TIMEOUT
        ]
        for sid in expired:
            await self._save_session(sid)
            if sid in self._active_sessions:
                del self._active_sessions[sid]

    async def _flush_all(self):
        for sid in list(self._active_sessions.keys()):
            await self._save_session(sid)

    async def close(self):
        await self._flush_all()
        if self._redis:
            await self._redis.aclose()
        if self._pg:
            await self._pg.close()
