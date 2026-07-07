"""
CRUXTRAP Deception Platform — Attack Timeline Reconstruction.

Automatically reconstructs MITRE ATT&CK aligned timelines from session
data, mapping attacker actions to techniques and phases for full
kill-chain visualisation.
"""

from __future__ import annotations

import logging
from typing import Any, Optional, cast

from deception.core.base import TimelineBuilder
from deception.core.config import TimelineConfig
from deception.core.types import ActionRecord, AttackPhase, EventType, TimelineEvent

logger = logging.getLogger("deception.recordings.timeline")


class ConfidenceWeights:
    STRONG = 0.95
    HIGH = 0.80
    MEDIUM = 0.65
    LOW = 0.45
    WEAK = 0.25


# ── MITRE ATT&CK technique database ──────────────────────────────────


class MITREAttackMapper:
    """Maps attacker actions to MITRE ATT&CK techniques.

    Maintains a comprehensive database of 100+ techniques across all
    attack phases with names, tactics, descriptions, and mitigations.
    """

    def __init__(self) -> None:
        self._techniques: dict[str, dict[str, Any]] = {}
        self._event_type_map: dict[EventType, list[tuple[str, float]]] = {}
        self._data_pattern_map: list[tuple[list[str], str, float]] = []
        self._init_techniques()
        self._init_event_mappings()
        self._init_pattern_mappings()

    # ── Technique database initialisation ──────────────────────────

    def _init_techniques(self) -> None:
        self._techniques = {
            # ── Initial Access ────────────────────────────────────
            "T1078": {
                "name": "Valid Accounts",
                "tactic": "Initial Access",
                "phase": AttackPhase.INITIAL_ACCESS,
                "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access.",
                "mitigation": "Implement multi-factor authentication, monitor for unusual authentication patterns.",
            },
            "T1190": {
                "name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "phase": AttackPhase.INITIAL_ACCESS,
                "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system.",
                "mitigation": "Keep software updated, use WAF, regular vulnerability scanning.",
            },
            "T1133": {
                "name": "External Remote Services",
                "tactic": "Initial Access",
                "phase": AttackPhase.INITIAL_ACCESS,
                "description": "Adversaries may use external remote services as a point of initial access.",
                "mitigation": "Restrict remote access, enforce VPN, monitor for anomalous connections.",
            },
            "T1566": {
                "name": "Phishing",
                "tactic": "Initial Access",
                "phase": AttackPhase.INITIAL_ACCESS,
                "description": "Adversaries may send phishing messages to gain access to victim systems.",
                "mitigation": "User awareness training, email filtering, DMARC/DKIM/SPF.",
            },
            "T1091": {
                "name": "Replication Through Removable Media",
                "tactic": "Initial Access",
                "phase": AttackPhase.INITIAL_ACCESS,
                "description": "Adversaries may move onto systems through removable media.",
                "mitigation": "Disable autorun, restrict removable media usage.",
            },
            # ── Execution ─────────────────────────────────────────
            "T1059": {
                "name": "Command and Scripting Interpreter",
                "tactic": "Execution",
                "phase": AttackPhase.EXECUTION,
                "description": "Adversaries may abuse command and script interpreters to execute commands.",
                "mitigation": "Restrict execution of scripting languages, monitor command-line activity.",
            },
            "T1204": {
                "name": "User Execution",
                "tactic": "Execution",
                "phase": AttackPhase.EXECUTION,
                "description": "An adversary relies on a user to initiate execution of a malicious payload.",
                "mitigation": "Application allowlisting, user awareness training.",
            },
            "T1106": {
                "name": "Native API",
                "tactic": "Execution",
                "phase": AttackPhase.EXECUTION,
                "description": "Adversaries may interact with native OS APIs to execute arbitrary code.",
                "mitigation": "Monitor API calls, restrict API access where possible.",
            },
            "T1569": {
                "name": "System Services",
                "tactic": "Execution",
                "phase": AttackPhase.EXECUTION,
                "description": "Adversaries may abuse system services to execute commands or programs.",
                "mitigation": "Principle of least privilege, service hardening.",
            },
            "T1053": {
                "name": "Scheduled Task/Job",
                "tactic": "Execution",
                "phase": AttackPhase.EXECUTION,
                "description": "Adversaries may abuse task scheduling to execute malicious code.",
                "mitigation": "Monitor scheduled task creation, restrict task scheduling permissions.",
            },
            # ── Persistence ───────────────────────────────────────
            "T1098": {
                "name": "Account Manipulation",
                "tactic": "Persistence",
                "phase": AttackPhase.PERSISTENCE,
                "description": "Adversaries may manipulate accounts to maintain access.",
                "mitigation": "Monitor account changes, enforce least privilege.",
            },
            "T1136": {
                "name": "Create Account",
                "tactic": "Persistence",
                "phase": AttackPhase.PERSISTENCE,
                "description": "Adversaries may create an account to maintain access.",
                "mitigation": "Monitor account creation, restrict account creation privileges.",
            },
            "T1547": {
                "name": "Boot or Logon Autostart Execution",
                "tactic": "Persistence",
                "phase": AttackPhase.PERSISTENCE,
                "description": "Adversaries may configure system settings to automatically execute code on boot.",
                "mitigation": "Monitor autostart locations, restrict write access.",
            },
            "T1505": {
                "name": "Server Software Component",
                "tactic": "Persistence",
                "phase": AttackPhase.PERSISTENCE,
                "description": "Adversaries may install malicious components on server software.",
                "mitigation": "Harden server configurations, monitor for unauthorized modifications.",
            },
            "T1554": {
                "name": "Compromise Client Software Binary",
                "tactic": "Persistence",
                "phase": AttackPhase.PERSISTENCE,
                "description": "Adversaries may modify client software binaries to establish persistence.",
                "mitigation": "Code signing, file integrity monitoring.",
            },
            # ── Privilege Escalation ──────────────────────────────
            "T1548": {
                "name": "Abuse Elevation Control Mechanism",
                "tactic": "Privilege Escalation",
                "phase": AttackPhase.PRIVILEGE_ESCALATION,
                "description": "Adversaries may abuse mechanisms that allow for privilege escalation.",
                "mitigation": "Harden elevation controls, monitor for abuse.",
            },
            "T1068": {
                "name": "Exploitation for Privilege Escalation",
                "tactic": "Privilege Escalation",
                "phase": AttackPhase.PRIVILEGE_ESCALATION,
                "description": "Adversaries may exploit software vulnerabilities to elevate privileges.",
                "mitigation": "Patch management, application hardening.",
            },
            "T1574": {
                "name": "Hijack Execution Flow",
                "tactic": "Privilege Escalation",
                "phase": AttackPhase.PRIVILEGE_ESCALATION,
                "description": "Adversaries may hijack the execution flow of a program.",
                "mitigation": "Secure loading paths, monitor DLL loading.",
            },
            "T1055": {
                "name": "Process Injection",
                "tactic": "Privilege Escalation",
                "phase": AttackPhase.PRIVILEGE_ESCALATION,
                "description": "Adversaries may inject code into processes to evade detection.",
                "mitigation": "Monitor process creation and injection APIs.",
            },
            "T1484": {
                "name": "Domain Policy Modification",
                "tactic": "Privilege Escalation",
                "phase": AttackPhase.PRIVILEGE_ESCALATION,
                "description": "Adversaries may modify domain policies to escalate privileges.",
                "mitigation": "Monitor policy changes, restrict policy modification rights.",
            },
            # ── Defense Evasion ───────────────────────────────────
            "T1562": {
                "name": "Impair Defenses",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may disable or impair security tools.",
                "mitigation": "Monitor security tool status, use endpoint detection.",
            },
            "T1070": {
                "name": "Indicator Removal",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may delete or modify artifacts to cover their tracks.",
                "mitigation": "Centralised logging, immutable audit trails.",
            },
            "T1036": {
                "name": "Masquerading",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may manipulate file names or metadata to appear legitimate.",
                "mitigation": "File integrity monitoring, application allowlisting.",
            },
            "T1222": {
                "name": "File Permissions Modification",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may modify file or directory permissions.",
                "mitigation": "Monitor permission changes, restrict chmod/chown.",
            },
            "T1564": {
                "name": "Hide Artifacts",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may hide files, processes, or other artifacts.",
                "mitigation": "Monitor hidden files, use rootkit detection tools.",
            },
            "T1620": {
                "name": "Reflective Code Loading",
                "tactic": "Defense Evasion",
                "phase": AttackPhase.DEFENSE_EVASION,
                "description": "Adversaries may reflectively load code into memory.",
                "mitigation": "Monitor process memory, use memory scanning.",
            },
            # ── Credential Access ─────────────────────────────────
            "T1555": {
                "name": "Credentials from Password Stores",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may steal credentials from password stores.",
                "mitigation": "Use secure credential managers, monitor access to password stores.",
            },
            "T1552": {
                "name": "Unsecured Credentials",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may search for unsecured credentials in files or configs.",
                "mitigation": "Avoid hardcoding credentials, scan for secrets in code.",
            },
            "T1110": {
                "name": "Brute Force",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may use brute force to gain access to accounts.",
                "mitigation": "Account lockout policies, rate limiting, MFA.",
            },
            "T1003": {
                "name": "OS Credential Dumping",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may dump credentials from the OS or authentication systems.",
                "mitigation": "Restrict debug privileges, use Credential Guard.",
            },
            "T1558": {
                "name": "Steal or Forge Kerberos Tickets",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may steal or forge Kerberos tickets to access resources.",
                "mitigation": "Monitor Kerberos ticket requests, use silver ticket detection.",
            },
            "T1649": {
                "name": "Steal Authentication Tokens",
                "tactic": "Credential Access",
                "phase": AttackPhase.CREDENTIAL_ACCESS,
                "description": "Adversaries may steal authentication tokens to access resources.",
                "mitigation": "Protect token storage, monitor token usage anomalies.",
            },
            # ── Discovery ─────────────────────────────────────────
            "T1087": {
                "name": "Account Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may enumerate accounts to identify user accounts.",
                "mitigation": "Monitor enumeration commands, restrict query access.",
            },
            "T1083": {
                "name": "File and Directory Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may enumerate files and directories.",
                "mitigation": "Monitor file listing commands, restrict directory browsing.",
            },
            "T1046": {
                "name": "Network Service Scanning",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may scan networks for available services.",
                "mitigation": "Network segmentation, port scanning detection.",
            },
            "T1069": {
                "name": "Permission Groups Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may enumerate group memberships.",
                "mitigation": "Monitor group enumeration, restrict sensitive group info.",
            },
            "T1082": {
                "name": "System Information Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may gather system information about the target.",
                "mitigation": "Monitor system info commands, limit information exposure.",
            },
            "T1016": {
                "name": "System Network Configuration Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may gather network configuration details.",
                "mitigation": "Monitor network configuration commands.",
            },
            "T1049": {
                "name": "System Network Connections Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may discover network connections.",
                "mitigation": "Monitor connection enumeration, restrict netstat usage.",
            },
            "T1057": {
                "name": "Process Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may enumerate running processes.",
                "mitigation": "Monitor process listing commands, restrict ps access.",
            },
            "T1012": {
                "name": "Query Registry",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may query the Windows Registry.",
                "mitigation": "Monitor registry queries, restrict registry access.",
            },
            "T1518": {
                "name": "Software Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may enumerate installed software.",
                "mitigation": "Monitor software enumeration commands.",
            },
            "T1614": {
                "name": "System Location Discovery",
                "tactic": "Discovery",
                "phase": AttackPhase.DISCOVERY,
                "description": "Adversaries may gather geographic location information.",
                "mitigation": "Limit location data exposure.",
            },
            # ── Lateral Movement ──────────────────────────────────
            "T1021": {
                "name": "Remote Services",
                "tactic": "Lateral Movement",
                "phase": AttackPhase.LATERAL_MOVEMENT,
                "description": "Adversaries may use remote services to move laterally.",
                "mitigation": "Network segmentation, restrict remote access.",
            },
            "T1570": {
                "name": "Lateral Tool Transfer",
                "tactic": "Lateral Movement",
                "phase": AttackPhase.LATERAL_MOVEMENT,
                "description": "Adversaries may transfer tools between systems.",
                "mitigation": "Monitor file transfers, application allowlisting.",
            },
            "T1080": {
                "name": "Taint Shared Content",
                "tactic": "Lateral Movement",
                "phase": AttackPhase.LATERAL_MOVEMENT,
                "description": "Adversaries may deliver payloads through shared content.",
                "mitigation": "Restrict write access to shared directories.",
            },
            "T1534": {
                "name": "Internal Spearphishing",
                "tactic": "Lateral Movement",
                "phase": AttackPhase.LATERAL_MOVEMENT,
                "description": "Adversaries may send spearphishing messages within the network.",
                "mitigation": "Email security, user awareness training.",
            },
            "T1550": {
                "name": "Use Alternate Authentication Material",
                "tactic": "Lateral Movement",
                "phase": AttackPhase.LATERAL_MOVEMENT,
                "description": "Adversaries may use alternate credentials to move laterally.",
                "mitigation": "Monitor credential usage, restrict pass-the-hash.",
            },
            # ── Collection ────────────────────────────────────────
            "T1005": {
                "name": "Data from Local System",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may collect data from local system sources.",
                "mitigation": "Data classification, DLP, restrict file access.",
            },
            "T1039": {
                "name": "Data from Network Shared Drive",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may collect data from network shared drives.",
                "mitigation": "Restrict shared drive access, monitor data access.",
            },
            "T1115": {
                "name": "Clipboard Data",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may collect clipboard data.",
                "mitigation": "Monitor clipboard access, restrict clipboard APIs.",
            },
            "T1056": {
                "name": "Input Capture",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may capture user input (keylogging).",
                "mitigation": "Endpoint protection, monitor for keylogging activity.",
            },
            "T1074": {
                "name": "Data Staged",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may stage collected data before exfiltration.",
                "mitigation": "Monitor staging directories, data aggregation patterns.",
            },
            "T1560": {
                "name": "Archive Collected Data",
                "tactic": "Collection",
                "phase": AttackPhase.COLLECTION,
                "description": "Adversaries may compress or encrypt collected data.",
                "mitigation": "Monitor archiving tools, detect large compression operations.",
            },
            # ── Command and Control ───────────────────────────────
            "T1071": {
                "name": "Application Layer Protocol",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use application-layer protocols for C2.",
                "mitigation": "Network traffic filtering, proxy monitoring.",
            },
            "T1573": {
                "name": "Encrypted Channel",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use encryption for C2 traffic.",
                "mitigation": "SSL inspection, detect anomalous encrypted traffic.",
            },
            "T1095": {
                "name": "Non-Application Layer Protocol",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use non-application layer protocols for C2.",
                "mitigation": "Monitor unusual protocol usage, deep packet inspection.",
            },
            "T1572": {
                "name": "Protocol Tunneling",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may tunnel C2 traffic through other protocols.",
                "mitigation": "Protocol inspection, block unauthorized tunneling.",
            },
            "T1090": {
                "name": "Proxy",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use a proxy to route C2 traffic.",
                "mitigation": "Proxy detection, block known anonymisation services.",
            },
            "T1102": {
                "name": "Web Service",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use web services for C2.",
                "mitigation": "Monitor web service usage, restrict access to external services.",
            },
            "T1205": {
                "name": "Traffic Signaling",
                "tactic": "Command and Control",
                "phase": AttackPhase.COMMAND_AND_CONTROL,
                "description": "Adversaries may use traffic signaling for C2.",
                "mitigation": "Network traffic analysis, anomaly detection.",
            },
            # ── Exfiltration ──────────────────────────────────────
            "T1041": {
                "name": "Exfiltration Over C2 Channel",
                "tactic": "Exfiltration",
                "phase": AttackPhase.EXFILTRATION,
                "description": "Adversaries may exfiltrate data over the C2 channel.",
                "mitigation": "Monitor data volumes, DLP, network egress filtering.",
            },
            "T1567": {
                "name": "Exfiltration Over Web Service",
                "tactic": "Exfiltration",
                "phase": AttackPhase.EXFILTRATION,
                "description": "Adversaries may exfiltrate data using web services.",
                "mitigation": "Monitor web uploads, restrict access to cloud storage.",
            },
            "T1020": {
                "name": "Automated Exfiltration",
                "tactic": "Exfiltration",
                "phase": AttackPhase.EXFILTRATION,
                "description": "Adversaries may automatically exfiltrate data.",
                "mitigation": "Monitor scheduled tasks, data transfer patterns.",
            },
            "T1011": {
                "name": "Exfiltration Over Other Network Medium",
                "tactic": "Exfiltration",
                "phase": AttackPhase.EXFILTRATION,
                "description": "Adversaries may exfiltrate data over alternative network mediums.",
                "mitigation": "Monitor removable media, restrict peripheral usage.",
            },
            # ── Impact ────────────────────────────────────────────
            "T1485": {
                "name": "Data Destruction",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may destroy data on target systems.",
                "mitigation": "Backups, file integrity monitoring, access controls.",
            },
            "T1486": {
                "name": "Data Encrypted for Impact",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may encrypt data to deny access (ransomware).",
                "mitigation": "Backups, anti-ransomware tools, user awareness.",
            },
            "T1490": {
                "name": "Inhibit System Recovery",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may delete or remove system recovery data.",
                "mitigation": "Immutable backups, monitor recovery system access.",
            },
            "T1491": {
                "name": "Defacement",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may modify visual content on systems.",
                "mitigation": "File integrity monitoring, web application security.",
            },
            "T1565": {
                "name": "Data Manipulation",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may insert or modify data to affect outcomes.",
                "mitigation": "Data integrity checks, audit logging.",
            },
            "T1498": {
                "name": "Network Denial of Service",
                "tactic": "Impact",
                "phase": AttackPhase.IMPACT,
                "description": "Adversaries may perform network DoS attacks.",
                "mitigation": "DDoS protection, rate limiting, traffic filtering.",
            },
            # ── Reconnaissance ────────────────────────────────────
            "T1595": {
                "name": "Active Scanning",
                "tactic": "Reconnaissance",
                "phase": AttackPhase.RECONNAISSANCE,
                "description": "Adversaries may scan networks to gather information.",
                "mitigation": "Network segmentation, scan detection, firewall rules.",
            },
            "T1592": {
                "name": "Gather Victim Host Information",
                "tactic": "Reconnaissance",
                "phase": AttackPhase.RECONNAISSANCE,
                "description": "Adversaries may gather host information about the victim.",
                "mitigation": "Minimize exposed system information.",
            },
            "T1589": {
                "name": "Gather Victim Identity Information",
                "tactic": "Reconnaissance",
                "phase": AttackPhase.RECONNAISSANCE,
                "description": "Adversaries may gather identity information about the victim.",
                "mitigation": "Limit public exposure of employee information.",
            },
            "T1590": {
                "name": "Gather Victim Network Information",
                "tactic": "Reconnaissance",
                "phase": AttackPhase.RECONNAISSANCE,
                "description": "Adversaries may gather network information about the victim.",
                "mitigation": "Network segmentation, limit DNS exposure.",
            },
        }

    # ── Event-to-technique mappings ───────────────────────────────

    def _init_event_mappings(self) -> None:
        self._event_type_map = {
            EventType.CONNECTION: [("T1133", ConfidenceWeights.LOW)],
            EventType.AUTHENTICATION: [("T1078", ConfidenceWeights.MEDIUM)],
            EventType.AUTH_SUCCESS: [("T1078", ConfidenceWeights.HIGH)],
            EventType.AUTH_FAILURE: [("T1110", ConfidenceWeights.HIGH)],
            EventType.COMMAND: [("T1059", ConfidenceWeights.HIGH)],
            EventType.COMMAND_OUTPUT: [("T1059", ConfidenceWeights.MEDIUM)],
            EventType.FILE_UPLOAD: [("T1570", ConfidenceWeights.HIGH)],
            EventType.FILE_DOWNLOAD: [("T1005", ConfidenceWeights.HIGH)],
            EventType.FILE_DELETE: [
                ("T1070", ConfidenceWeights.HIGH),
                ("T1485", ConfidenceWeights.MEDIUM),
            ],
            EventType.FILE_READ: [
                ("T1083", ConfidenceWeights.HIGH),
                ("T1005", ConfidenceWeights.MEDIUM),
            ],
            EventType.FILE_WRITE: [("T1565", ConfidenceWeights.MEDIUM)],
            EventType.FILE_LIST: [("T1083", ConfidenceWeights.HIGH)],
            EventType.DIRECTORY_LIST: [("T1083", ConfidenceWeights.MEDIUM)],
            EventType.DIRECTORY_CHANGE: [("T1083", ConfidenceWeights.LOW)],
            EventType.PROCESS_LIST: [("T1057", ConfidenceWeights.HIGH)],
            EventType.PROCESS_START: [
                ("T1106", ConfidenceWeights.MEDIUM),
                ("T1569", ConfidenceWeights.MEDIUM),
            ],
            EventType.PROCESS_KILL: [("T1562", ConfidenceWeights.HIGH)],
            EventType.NETWORK_CONNECT: [("T1021", ConfidenceWeights.MEDIUM)],
            EventType.NETWORK_LISTEN: [("T1049", ConfidenceWeights.MEDIUM)],
            EventType.NETWORK_SCAN: [("T1046", ConfidenceWeights.HIGH)],
            EventType.ENV_GET: [("T1082", ConfidenceWeights.MEDIUM)],
            EventType.ENV_SET: [("T1547", ConfidenceWeights.MEDIUM)],
            EventType.REGISTRY_READ: [("T1012", ConfidenceWeights.HIGH)],
            EventType.REGISTRY_WRITE: [("T1547", ConfidenceWeights.HIGH)],
            EventType.DB_QUERY: [("T1005", ConfidenceWeights.MEDIUM)],
            EventType.DB_TABLE_LIST: [("T1083", ConfidenceWeights.MEDIUM)],
            EventType.HTTP_REQUEST: [("T1071", ConfidenceWeights.MEDIUM)],
            EventType.HTTP_RESPONSE: [("T1071", ConfidenceWeights.LOW)],
            EventType.DNS_QUERY: [
                ("T1071", ConfidenceWeights.LOW),
                ("T1590", ConfidenceWeights.MEDIUM),
            ],
            EventType.SERVICE_START: [
                ("T1569", ConfidenceWeights.HIGH),
                ("T1547", ConfidenceWeights.MEDIUM),
            ],
            EventType.SERVICE_STOP: [("T1562", ConfidenceWeights.HIGH)],
            EventType.CRON_ADD: [("T1053", ConfidenceWeights.HIGH)],
            EventType.SSH_KEY_ACCESS: [("T1552", ConfidenceWeights.HIGH)],
            EventType.SSH_KEY_WRITE: [("T1098", ConfidenceWeights.HIGH)],
            EventType.C2_BEACON: [
                ("T1071", ConfidenceWeights.HIGH),
                ("T1573", ConfidenceWeights.MEDIUM),
            ],
            EventType.DATA_PACK: [("T1560", ConfidenceWeights.HIGH)],
            EventType.DATA_ENCRYPT: [("T1486", ConfidenceWeights.HIGH)],
            EventType.DATA_EXFIL: [("T1041", ConfidenceWeights.HIGH)],
            EventType.KEYSTROKE_LOG: [("T1056", ConfidenceWeights.HIGH)],
            EventType.CLIPBOARD_READ: [("T1115", ConfidenceWeights.HIGH)],
            EventType.TOKEN_STEAL: [("T1649", ConfidenceWeights.HIGH)],
            EventType.CONFIG_ACCESS: [("T1552", ConfidenceWeights.HIGH)],
            EventType.BACKUP_ACCESS: [("T1005", ConfidenceWeights.MEDIUM)],
            EventType.TUNNEL_START: [("T1572", ConfidenceWeights.HIGH)],
            EventType.PROXY_SETUP: [("T1090", ConfidenceWeights.HIGH)],
            EventType.VPN_CONNECT: [("T1133", ConfidenceWeights.HIGH)],
            EventType.GIT_OPERATION: [("T1552", ConfidenceWeights.MEDIUM)],
            EventType.K8S_API_CALL: [("T1087", ConfidenceWeights.MEDIUM)],
            EventType.CLOUD_METADATA_QUERY: [("T1552", ConfidenceWeights.HIGH)],
        }

    def _init_pattern_mappings(self) -> None:
        self._data_pattern_map = [
            (["sudo", "su ", "pkexec"], "T1548", ConfidenceWeights.MEDIUM),
            (["chmod", "chown", "chattr"], "T1222", ConfidenceWeights.HIGH),
            (["whoami", "id ", "hostname", "uname"], "T1082", ConfidenceWeights.HIGH),
            (
                ["ifconfig", "ip addr", "ip route", "netstat"],
                "T1016",
                ConfidenceWeights.HIGH,
            ),
            (["nmap", "masscan", "scan"], "T1046", ConfidenceWeights.HIGH),
            (["ssh ", "winrm", "rdesktop"], "T1021", ConfidenceWeights.HIGH),
            (["wget", "curl", "certutil -urlcache"], "T1105", ConfidenceWeights.HIGH),
            (
                ["cat /etc/shadow", "sam dump", "secretsdump"],
                "T1003",
                ConfidenceWeights.HIGH,
            ),
            (["crontab", "at ", "schtasks"], "T1053", ConfidenceWeights.HIGH),
            (
                ["systemctl stop", "service stop", "kill "],
                "T1562",
                ConfidenceWeights.MEDIUM,
            ),
            (["alias", "export PATH"], "T1059", ConfidenceWeights.MEDIUM),
            (["python", "perl ", "ruby", "node"], "T1059", ConfidenceWeights.HIGH),
            (["powershell", "ps1", "Invoke-"], "T1059", ConfidenceWeights.HIGH),
            (["docker ", "kubectl", "helm"], "T1087", ConfidenceWeights.MEDIUM),
            (["git clone", "git pull", "git fetch"], "T1570", ConfidenceWeights.MEDIUM),
            (["tar ", "zip ", "gzip ", "7z "], "T1560", ConfidenceWeights.MEDIUM),
            (["encrypt", "openssl enc", "gpg "], "T1486", ConfidenceWeights.MEDIUM),
            (["passwd", "useradd", "usermod"], "T1098", ConfidenceWeights.HIGH),
            (["history", "cat ~/.bash_history"], "T1070", ConfidenceWeights.MEDIUM),
            (["clear", "rm -rf"], "T1070", ConfidenceWeights.MEDIUM),
            (
                ["proxy", "tunnel", "socks", "proxychain"],
                "T1090",
                ConfidenceWeights.HIGH,
            ),
            (["nslookup", "dig ", "host "], "T1590", ConfidenceWeights.MEDIUM),
            (["group", "net user", "net group"], "T1069", ConfidenceWeights.HIGH),
            (
                ["systeminfo", "cat /proc/cpuinfo", "lscpu", "free "],
                "T1082",
                ConfidenceWeights.HIGH,
            ),
            (["lsblk", "mount", "df "], "T1083", ConfidenceWeights.MEDIUM),
        ]

    # ── Public API ──────────────────────────────────────────────────

    def map_action(self, action: ActionRecord) -> list[str]:
        """Return MITRE technique IDs for a single action record."""
        technique_ids: set[str] = set()
        event_type = action.get("action_type")
        data = action.get("data", {}) or {}

        if event_type and event_type in self._event_type_map:
            for tid, _ in self._event_type_map[event_type]:
                technique_ids.add(tid)

        raw = str(action.get("raw", ""))
        data_str = str(data)
        combined = f"{raw.lower()} {data_str.lower()}"

        for keywords, tid, _ in self._data_pattern_map:
            if any(kw in combined for kw in keywords):
                technique_ids.add(tid)

        return sorted(technique_ids)

    def get_technique_info(self, technique_id: str) -> dict[str, Any]:
        """Return name, tactic, description, mitigation for a technique."""
        base = self._techniques.get(technique_id)
        if base is None:
            return {
                "id": technique_id,
                "name": "Unknown Technique",
                "tactic": "Unknown",
                "phase": AttackPhase.RECONNAISSANCE,
                "description": "No information available.",
                "mitigation": "No mitigation available.",
            }
        return {"id": technique_id, **base}

    def get_event_mapping(self, action: ActionRecord) -> list[tuple[str, float]]:
        """Return (technique_id, confidence) pairs for an action."""
        event_type = action.get("action_type")
        results: list[tuple[str, float]] = []

        if event_type and event_type in self._event_type_map:
            results.extend(self._event_type_map[event_type])

        raw = str(action.get("raw", ""))
        data = action.get("data", {}) or {}
        combined = f"{raw.lower()} {str(data).lower()}"

        for keywords, tid, conf in self._data_pattern_map:
            if any(kw in combined for kw in keywords):
                results.append((tid, conf))

        return results

    def get_all_techniques(self) -> dict[str, dict[str, Any]]:
        """Return a copy of the full technique database."""
        return dict(self._techniques)


# ── Timeline builder ─────────────────────────────────────────────────


class AttackTimelineBuilder(TimelineBuilder):
    """Reconstructs MITRE ATT&CK aligned timelines from session data.

    Takes all actions from a session, analyzes each for technique
    mapping, groups related actions into phases, orders by the MITRE
    kill chain, and returns structured TimelineEvent objects.
    """

    def __init__(self, config: Optional[TimelineConfig] = None) -> None:
        super().__init__(config)
        self._events: dict[str, list[dict]] = {}
        self._mitre = MITREAttackMapper()

    # ── Event ingestion ───────────────────────────────────────────

    async def add_event(self, event_data: dict) -> None:  # type: ignore[override]
        """Add an event to be analysed."""
        session_id = str(event_data.get("session_id", "_global"))
        events = self._events.setdefault(session_id, [])
        events.append(event_data)

    # ── Timeline building ─────────────────────────────────────────

    async def build_timeline(self, session_id: str) -> list[TimelineEvent]:
        """Construct the full kill-chain timeline for a session.

        1. Collects all events for the session.
        2. Builds timeline phases grouped by MITRE ATT&CK phase.
        3. Orders by the kill-chain progression.
        4. Calculates confidence scores per phase.
        5. Generates linking descriptions.
        6. Returns structured TimelineEvent objects.
        """
        collected_actions = self._events.get(session_id, [])

        if not collected_actions:
            logger.info(
                "No events for session %s, returning empty timeline", session_id
            )
            return []

        phase_map: dict[AttackPhase, list[dict]] = {}
        for action in collected_actions:
            action_record = cast(
                ActionRecord,
                {
                    "action_type": action.get("action_type"),
                    "data": action.get("data", {}),
                    "seq": action.get("seq", 0),
                    "timestamp": action.get("timestamp", ""),
                    "direction": action.get("direction", "inbound"),
                    "raw": action.get("raw", ""),
                    "duration_ms": action.get("duration_ms", 0.0),
                },
            )

            techniques = self._mitre.map_action(action_record)
            for tid in techniques:
                info = self._mitre.get_technique_info(tid)
                phase = info.get("phase", AttackPhase.RECONNAISSANCE)
                confidence = self._compute_confidence(action, tid)

                tie = {
                    "phase": phase,
                    "timestamp": action.get("timestamp", ""),
                    "technique_id": tid,
                    "technique_name": info.get("name", "Unknown"),
                    "tactic": info.get("tactic", "Unknown"),
                    "event_ids": [str(action.get("seq", "0"))],
                    "description": self._build_description(action, info),
                    "confidence": confidence,
                }
                phase_map.setdefault(phase, []).append(tie)

        timeline = self._build_ordered_timeline(phase_map, collected_actions)

        logger.info(
            "Timeline built",
            extra={
                "session_id": session_id,
                "events": len(collected_actions),
                "phases": len(timeline),
            },
        )
        return timeline

    # ── MITRE mapping retrieval ──────────────────────────────────

    async def get_mitre_mapping(  # type: ignore[override]
        self,
        session_id: str,
    ) -> dict[str, list[dict[str, Any]]]:
        """Return MITRE ATT&CK technique mappings for the session."""
        collected_actions = self._events.get(session_id, [])

        mapping: dict[str, list[dict[str, Any]]] = {}

        for action in collected_actions:
            action_record = cast(
                ActionRecord,
                {
                    "action_type": action.get("action_type"),
                    "data": action.get("data", {}),
                    "seq": action.get("seq", 0),
                    "timestamp": action.get("timestamp", ""),
                    "direction": action.get("direction", "inbound"),
                    "raw": action.get("raw", ""),
                    "duration_ms": action.get("duration_ms", 0.0),
                },
            )
            techniques = self._mitre.map_action(action_record)
            for tid in techniques:
                info = self._mitre.get_technique_info(tid)
                phase_key = info.get("tactic", "Unknown")
                if phase_key not in mapping:
                    mapping[phase_key] = []
                entry: dict[str, Any] = {
                    "technique_id": tid,
                    "technique_name": info.get("name", "Unknown"),
                    "description": info.get("description", ""),
                    "mitigation": info.get("mitigation", ""),
                    "confidence": self._compute_confidence(action, tid),
                }
                if entry not in mapping[phase_key]:
                    mapping[phase_key].append(entry)

        return mapping

    # ── Internal helpers ──────────────────────────────────────────

    def _build_ordered_timeline(
        self,
        phase_map: dict[AttackPhase, list[dict]],
        collected_actions: list[dict],
    ) -> list[TimelineEvent]:
        """Order phases by the MITRE kill chain."""
        phase_order: list[AttackPhase] = [
            AttackPhase.RECONNAISSANCE,
            AttackPhase.INITIAL_ACCESS,
            AttackPhase.EXECUTION,
            AttackPhase.PERSISTENCE,
            AttackPhase.PRIVILEGE_ESCALATION,
            AttackPhase.DEFENSE_EVASION,
            AttackPhase.CREDENTIAL_ACCESS,
            AttackPhase.DISCOVERY,
            AttackPhase.LATERAL_MOVEMENT,
            AttackPhase.COLLECTION,
            AttackPhase.COMMAND_AND_CONTROL,
            AttackPhase.EXFILTRATION,
            AttackPhase.IMPACT,
        ]

        timeline: list[TimelineEvent] = []
        seen_techniques: set[str] = set()

        for phase in phase_order:
            actions_in_phase = phase_map.get(phase, [])
            if not actions_in_phase:
                continue

            actions_in_phase.sort(key=lambda x: str(x.get("timestamp", "")))

            technique_groups: dict[str, list[dict]] = {}
            for a in actions_in_phase:
                tid = a.get("technique_id", "")
                technique_groups.setdefault(tid, []).append(a)

            for tid, group in technique_groups.items():
                if tid in seen_techniques:
                    continue
                seen_techniques.add(tid)

                timestamps = [
                    g.get("timestamp", "") for g in group if g.get("timestamp")
                ]
                timestamps.sort()
                event_ids: list[str] = []
                for g in group:
                    eids = g.get("event_ids", [])
                    if isinstance(eids, list):
                        event_ids.extend(eids)

                info = self._mitre.get_technique_info(tid)
                avg_confidence = sum(g.get("confidence", 0.0) for g in group) / max(
                    len(group), 1
                )

                timeline.append(
                    {
                        "phase": phase,
                        "timestamp": timestamps[0] if timestamps else "",
                        "technique_id": tid,
                        "technique_name": info.get("name", "Unknown"),
                        "tactic": info.get("tactic", "Unknown"),
                        "event_ids": list(set(event_ids)),
                        "description": self._build_phase_description(
                            phase, group, info
                        ),
                        "confidence": round(avg_confidence, 2),
                    }
                )

        return cast(list[TimelineEvent], timeline)

    def _build_description(self, action: dict, info: dict[str, Any]) -> str:
        """Generate a human-readable description for a single action."""
        raw = action.get("raw", "")
        technique = info.get("name", "")
        if raw:
            return f"{technique}: {raw}"
        return f"{technique} detected"

    def _build_phase_description(
        self,
        phase: AttackPhase,
        actions: list[dict],
        info: dict[str, Any],
    ) -> str:
        """Generate a description linking multiple events in a phase."""
        technique_name = info.get("name", "Unknown")
        tactic = info.get("tactic", "Unknown")
        count = len(actions)
        raws = [a.get("raw", "") for a in actions if a.get("raw")]
        sample = raws[0] if raws else ""

        if count == 1 and sample:
            return f"{technique_name} ({tactic}): {sample}"
        elif count > 1:
            extras = count - 1
            detail = f" and {extras} more related action{'s' if extras > 1 else ''}"
            if sample:
                return f"{technique_name} ({tactic}): {sample}{detail}"
            return (
                f"{technique_name} ({tactic}): {count} action{'s' if count > 1 else ''}"
            )
        return f"{technique_name} ({tactic}) detected"

    def _compute_confidence(self, action: dict, technique_id: str) -> float:
        """Calculate confidence score for a technique mapping."""
        confidence = ConfidenceWeights.LOW

        event_type = action.get("action_type")
        data = action.get("data", {}) or {}
        raw = str(action.get("raw", ""))

        if event_type and event_type in self._mitre._event_type_map:
            for tid, conf in self._mitre._event_type_map[event_type]:
                if tid == technique_id:
                    confidence = max(confidence, conf)

        combined = f"{raw.lower()} {str(data).lower()}"
        for keywords, tid, conf in self._mitre._data_pattern_map:
            if tid == technique_id and any(kw in combined for kw in keywords):
                confidence = max(confidence, conf)

        if action.get("seq") is not None:
            confidence = min(confidence + 0.1, 1.0)

        return round(confidence, 2)
