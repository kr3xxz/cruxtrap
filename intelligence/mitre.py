from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from intelligence.core.base import MITREMapper
from intelligence.core.config import IntelligenceConfig
from intelligence.core.types import AttackChain, MITREMapping


class MITRETechnique:
    def __init__(
        self,
        tid: str,
        name: str,
        tactic: str,
        subs: Optional[List[Dict[str, str]]] = None,
    ) -> None:
        self.id = tid
        self.name = name
        self.tactic = tactic
        self.subs = subs or []


TECHNIQUE_DB: Dict[str, MITRETechnique] = {
    # ── Reconnaissance ──
    "T1595": MITRETechnique(
        "T1595",
        "Active Scanning",
        "reconnaissance",
        [
            {"id": "T1595.001", "name": "Scanning IP Blocks"},
            {"id": "T1595.002", "name": "Vulnerability Scanning"},
        ],
    ),
    "T1598": MITRETechnique("T1598", "Phishing for Information", "reconnaissance", []),
    "T1590": MITRETechnique(
        "T1590", "Gather Victim Network Information", "reconnaissance", []
    ),
    # ── Resource Development ──
    "T1583": MITRETechnique(
        "T1583", "Acquire Infrastructure", "resource_development", []
    ),
    "T1588": MITRETechnique("T1588", "Obtain Capabilities", "resource_development", []),
    # ── Initial Access ──
    "T1190": MITRETechnique(
        "T1190", "Exploit Public-Facing Application", "initial_access", []
    ),
    "T1133": MITRETechnique("T1133", "External Remote Services", "initial_access", []),
    "T1199": MITRETechnique("T1199", "Trusted Relationship", "initial_access", []),
    "T1566": MITRETechnique(
        "T1566",
        "Phishing",
        "initial_access",
        [
            {"id": "T1566.001", "name": "Spearphishing Attachment"},
            {"id": "T1566.002", "name": "Spearphishing Link"},
        ],
    ),
    "T1189": MITRETechnique("T1189", "Drive-by Compromise", "initial_access", []),
    # ── Execution ──
    "T1059": MITRETechnique(
        "T1059",
        "Command and Scripting Interpreter",
        "execution",
        [
            {"id": "T1059.001", "name": "PowerShell"},
            {"id": "T1059.002", "name": "AppleScript"},
            {"id": "T1059.003", "name": "Windows Command Shell"},
            {"id": "T1059.004", "name": "Unix Shell"},
            {"id": "T1059.005", "name": "Visual Basic"},
            {"id": "T1059.006", "name": "Python"},
            {"id": "T1059.007", "name": "JavaScript"},
            {"id": "T1059.008", "name": "Network Device CLI"},
        ],
    ),
    "T1204": MITRETechnique(
        "T1204",
        "User Execution",
        "execution",
        [
            {"id": "T1204.001", "name": "Malicious Link"},
            {"id": "T1204.002", "name": "Malicious File"},
        ],
    ),
    "T1569": MITRETechnique(
        "T1569",
        "System Services",
        "execution",
        [
            {"id": "T1569.001", "name": "Launchctl"},
            {"id": "T1569.002", "name": "Service Execution"},
        ],
    ),
    "T1203": MITRETechnique(
        "T1203", "Exploitation for Client Execution", "execution", []
    ),
    "T1559": MITRETechnique(
        "T1559",
        "Inter-Process Communication",
        "execution",
        [
            {"id": "T1559.001", "name": "Component Object Model"},
            {"id": "T1559.002", "name": "Dynamic Data Exchange"},
        ],
    ),
    # ── Persistence ──
    "T1098": MITRETechnique(
        "T1098",
        "Account Manipulation",
        "persistence",
        [
            {"id": "T1098.001", "name": "Additional Credentials"},
            {"id": "T1098.002", "name": "Addition of Network Share"},
            {"id": "T1098.003", "name": "Add Office 365 Global Admin Role"},
            {"id": "T1098.004", "name": "SSH Authorized Keys"},
            {"id": "T1098.005", "name": "Device Registration"},
        ],
    ),
    "T1136": MITRETechnique(
        "T1136",
        "Create Account",
        "persistence",
        [
            {"id": "T1136.001", "name": "Local Account"},
            {"id": "T1136.002", "name": "Domain Account"},
            {"id": "T1136.003", "name": "Cloud Account"},
        ],
    ),
    "T1543": MITRETechnique(
        "T1543",
        "Create or Modify System Process",
        "persistence",
        [
            {"id": "T1543.001", "name": "Launch Agent"},
            {"id": "T1543.002", "name": "Systemd Service"},
            {"id": "T1543.003", "name": "Windows Service"},
            {"id": "T1543.004", "name": "Unix Shell Configuration"},
        ],
    ),
    "T1547": MITRETechnique(
        "T1547",
        "Boot or Logon Autostart Execution",
        "persistence",
        [
            {"id": "T1547.001", "name": "Registry Run Keys / Startup Folder"},
            {"id": "T1547.002", "name": "Authentication Package"},
            {"id": "T1547.003", "name": "Time Providers"},
            {"id": "T1547.004", "name": "Winlogon Helper DLL"},
            {"id": "T1547.005", "name": "Security Support Provider"},
            {"id": "T1547.006", "name": "Kernel Modules and Extensions"},
            {"id": "T1547.007", "name": "Re-opened Applications"},
            {"id": "T1547.009", "name": "Shortcut Modification"},
        ],
    ),
    "T1505": MITRETechnique(
        "T1505",
        "Server Software Component",
        "persistence",
        [
            {"id": "T1505.001", "name": "SQL Stored Procedures"},
            {"id": "T1505.002", "name": "Transport Agent"},
            {"id": "T1505.003", "name": "Web Shell"},
        ],
    ),
    "T1053": MITRETechnique(
        "T1053",
        "Scheduled Task/Job",
        "persistence",
        [
            {"id": "T1053.002", "name": "At"},
            {"id": "T1053.003", "name": "Cron"},
            {"id": "T1053.005", "name": "Scheduled Task"},
            {"id": "T1053.006", "name": "Systemd Timers"},
        ],
    ),
    "T1078": MITRETechnique(
        "T1078",
        "Valid Accounts",
        "persistence",
        [
            {"id": "T1078.001", "name": "Default Accounts"},
            {"id": "T1078.002", "name": "Domain Accounts"},
            {"id": "T1078.003", "name": "Local Accounts"},
            {"id": "T1078.004", "name": "Cloud Accounts"},
        ],
    ),
    # ── Privilege Escalation ──
    "T1055": MITRETechnique(
        "T1055",
        "Process Injection",
        "privilege_escalation",
        [
            {"id": "T1055.001", "name": "Dynamic-link Library Injection"},
            {"id": "T1055.002", "name": "Portable Executable Injection"},
            {"id": "T1055.003", "name": "Thread Execution Hijacking"},
            {"id": "T1055.004", "name": "Asynchronous Procedure Call"},
            {"id": "T1055.005", "name": "Thread Local Storage"},
            {"id": "T1055.008", "name": "Ptrace System Calls"},
            {"id": "T1055.009", "name": "Proc Memory"},
            {"id": "T1055.011", "name": "Extra Window Memory Injection"},
            {"id": "T1055.012", "name": "Process Hollowing"},
            {"id": "T1055.013", "name": "Process Doppelganging"},
        ],
    ),
    "T1068": MITRETechnique(
        "T1068", "Exploitation for Privilege Escalation", "privilege_escalation", []
    ),
    "T1548": MITRETechnique(
        "T1548",
        "Abuse Elevation Control Mechanism",
        "privilege_escalation",
        [
            {"id": "T1548.001", "name": "Setuid and Setgid"},
            {"id": "T1548.002", "name": "Bypass User Account Control"},
        ],
    ),
    "T1134": MITRETechnique(
        "T1134",
        "Access Token Manipulation",
        "privilege_escalation",
        [
            {"id": "T1134.001", "name": "Token Impersonation/Theft"},
            {"id": "T1134.002", "name": "Create Process with Token"},
            {"id": "T1134.003", "name": "Make and Impersonate Token"},
            {"id": "T1134.004", "name": "Parent PID Spoofing"},
            {"id": "T1134.005", "name": "SID-History Injection"},
        ],
    ),
    # ── Defense Evasion ──
    "T1562": MITRETechnique(
        "T1562",
        "Impair Defenses",
        "defense_evasion",
        [
            {"id": "T1562.001", "name": "Disable or Modify Tools"},
            {"id": "T1562.002", "name": "Disable Windows Event Logging"},
            {"id": "T1562.003", "name": "Disable or Modify System Firewall"},
            {"id": "T1562.004", "name": "Disable or Modify System Firewall"},
            {"id": "T1562.006", "name": "Indicator Blocking"},
            {"id": "T1562.007", "name": "Disable or Modify Cloud Firewall"},
            {"id": "T1562.008", "name": "Disable or Modify Cloud Logs"},
            {"id": "T1562.009", "name": "Safe Mode Boot"},
            {"id": "T1562.010", "name": "Downgrade Attack"},
            {"id": "T1562.011", "name": "NTFS File Attributes"},
        ],
    ),
    "T1036": MITRETechnique(
        "T1036",
        "Masquerading",
        "defense_evasion",
        [
            {"id": "T1036.001", "name": "Invalid Code Signature"},
            {"id": "T1036.002", "name": "Right-to-Left Override"},
            {"id": "T1036.003", "name": "Rename System Utilities"},
            {"id": "T1036.004", "name": "Masquerade Task or Service"},
            {"id": "T1036.005", "name": "Match Legitimate Name or Location"},
            {"id": "T1036.006", "name": "Space after Filename"},
            {"id": "T1036.007", "name": "Double File Extension"},
            {"id": "T1036.008", "name": "Masquerade Account Name"},
        ],
    ),
    "T1070": MITRETechnique(
        "T1070",
        "Indicator Removal",
        "defense_evasion",
        [
            {"id": "T1070.001", "name": "Clear Windows Event Logs"},
            {"id": "T1070.002", "name": "Clear Linux or Mac System Logs"},
            {"id": "T1070.003", "name": "Clear Command History"},
            {"id": "T1070.004", "name": "File Deletion"},
            {"id": "T1070.005", "name": "Network Share Connection Removal"},
            {"id": "T1070.006", "name": "Timestomp"},
            {"id": "T1070.007", "name": "Clear Network Connection History"},
            {"id": "T1070.008", "name": "Clear Mailbox Data"},
            {"id": "T1070.009", "name": "Clear Persistence"},
        ],
    ),
    "T1027": MITRETechnique(
        "T1027",
        "Obfuscated Files or Information",
        "defense_evasion",
        [
            {"id": "T1027.001", "name": "Binary Padding"},
            {"id": "T1027.002", "name": "Software Packing"},
            {"id": "T1027.003", "name": "Steganography"},
            {"id": "T1027.004", "name": "Compile After Delivery"},
            {"id": "T1027.005", "name": "Indicator Removal from Tools"},
            {"id": "T1027.006", "name": "HTML Smuggling"},
            {"id": "T1027.007", "name": "Dynamic API Resolution"},
            {"id": "T1027.008", "name": "Conditional Execution"},
            {"id": "T1027.009", "name": "Embedded Payloads"},
            {"id": "T1027.010", "name": "Command Obfuscation"},
            {"id": "T1027.011", "name": "Fileless Storage"},
        ],
    ),
    "T1140": MITRETechnique(
        "T1140", "Deobfuscate/Decode Files or Information", "defense_evasion", []
    ),
    # ── Credential Access ──
    "T1003": MITRETechnique(
        "T1003",
        "OS Credential Dumping",
        "credential_access",
        [
            {"id": "T1003.001", "name": "LSASS Memory"},
            {"id": "T1003.002", "name": "Security Account Manager"},
            {"id": "T1003.003", "name": "NTDS"},
            {"id": "T1003.004", "name": "LSA Secrets"},
            {"id": "T1003.005", "name": "Cached Domain Credentials"},
            {"id": "T1003.006", "name": "DCSync"},
            {"id": "T1003.007", "name": "Proc Filesystem"},
            {"id": "T1003.008", "name": "/etc/passwd and /etc/shadow"},
        ],
    ),
    "T1110": MITRETechnique(
        "T1110",
        "Brute Force",
        "credential_access",
        [
            {"id": "T1110.001", "name": "Password Guessing"},
            {"id": "T1110.002", "name": "Password Cracking"},
            {"id": "T1110.003", "name": "Password Spraying"},
            {"id": "T1110.004", "name": "Credential Stuffing"},
        ],
    ),
    "T1555": MITRETechnique(
        "T1555",
        "Credentials from Password Stores",
        "credential_access",
        [
            {"id": "T1555.001", "name": "Keychain"},
            {"id": "T1555.002", "name": "Securityd Memory"},
            {"id": "T1555.003", "name": "Web Browsers"},
            {"id": "T1555.004", "name": "Windows Credential Manager"},
            {"id": "T1555.005", "name": "Password Managers"},
        ],
    ),
    "T1552": MITRETechnique(
        "T1552",
        "Unsecured Credentials",
        "credential_access",
        [
            {"id": "T1552.001", "name": "Credentials In Files"},
            {"id": "T1552.002", "name": "Credentials in Registry"},
            {"id": "T1552.003", "name": "Bash History"},
            {"id": "T1552.004", "name": "Private Keys"},
            {"id": "T1552.005", "name": "Cloud Instance Metadata API"},
            {"id": "T1552.006", "name": "Group Policy Preferences"},
        ],
    ),
    "T1528": MITRETechnique(
        "T1528", "Steal Application Access Token", "credential_access", []
    ),
    # ── Discovery ──
    "T1082": MITRETechnique("T1082", "System Information Discovery", "discovery", []),
    "T1087": MITRETechnique(
        "T1087",
        "Account Discovery",
        "discovery",
        [
            {"id": "T1087.001", "name": "Local Account"},
            {"id": "T1087.002", "name": "Domain Account"},
            {"id": "T1087.003", "name": "Email Account"},
            {"id": "T1087.004", "name": "Cloud Account"},
        ],
    ),
    "T1069": MITRETechnique(
        "T1069",
        "Permission Groups Discovery",
        "discovery",
        [
            {"id": "T1069.001", "name": "Local Groups"},
            {"id": "T1069.002", "name": "Domain Groups"},
        ],
    ),
    "T1046": MITRETechnique("T1046", "Network Service Scanning", "discovery", []),
    "T1049": MITRETechnique(
        "T1049", "System Network Connections Discovery", "discovery", []
    ),
    "T1016": MITRETechnique(
        "T1016", "System Network Configuration Discovery", "discovery", []
    ),
    "T1057": MITRETechnique("T1057", "Process Discovery", "discovery", []),
    "T1033": MITRETechnique("T1033", "System Owner/User Discovery", "discovery", []),
    "T1083": MITRETechnique("T1083", "File and Directory Discovery", "discovery", []),
    "T1018": MITRETechnique("T1018", "Remote System Discovery", "discovery", []),
    "T1007": MITRETechnique("T1007", "System Service Discovery", "discovery", []),
    "T1012": MITRETechnique("T1012", "Query Registry", "discovery", []),
    "T1614": MITRETechnique(
        "T1614",
        "System Location Discovery",
        "discovery",
        [{"id": "T1614.001", "name": "System Language Discovery"}],
    ),
    "T1518": MITRETechnique(
        "T1518",
        "Software Discovery",
        "discovery",
        [{"id": "T1518.001", "name": "Security Software Discovery"}],
    ),
    # ── Lateral Movement ──
    "T1021": MITRETechnique(
        "T1021",
        "Remote Services",
        "lateral_movement",
        [
            {"id": "T1021.001", "name": "Remote Desktop Protocol"},
            {"id": "T1021.002", "name": "SMB/Windows Admin Shares"},
            {"id": "T1021.003", "name": "Distributed Component Object Model"},
            {"id": "T1021.004", "name": "SSH"},
            {"id": "T1021.005", "name": "VNC"},
            {"id": "T1021.006", "name": "Windows Remote Management"},
            {"id": "T1021.007", "name": "Windows Remote Management"},
        ],
    ),
    "T1570": MITRETechnique("T1570", "Lateral Tool Transfer", "lateral_movement", []),
    "T1550": MITRETechnique(
        "T1550",
        "Use Alternate Authentication Material",
        "lateral_movement",
        [
            {"id": "T1550.001", "name": "Application Access Token"},
            {"id": "T1550.002", "name": "Pass the Hash"},
            {"id": "T1550.003", "name": "Pass the Ticket"},
            {"id": "T1550.004", "name": "Web Session Cookie"},
        ],
    ),
    "T1072": MITRETechnique(
        "T1072", "Software Deployment Tools", "lateral_movement", []
    ),
    # ── Collection ──
    "T1114": MITRETechnique(
        "T1114",
        "Email Collection",
        "collection",
        [
            {"id": "T1114.001", "name": "Local Email Collection"},
            {"id": "T1114.002", "name": "Remote Email Collection"},
            {"id": "T1114.003", "name": "Email Forwarding Rule"},
        ],
    ),
    "T1115": MITRETechnique("T1115", "Clipboard Data", "collection", []),
    "T1005": MITRETechnique("T1005", "Data from Local System", "collection", []),
    "T1039": MITRETechnique(
        "T1039", "Data from Network Shared Drive", "collection", []
    ),
    "T1074": MITRETechnique(
        "T1074",
        "Data Staged",
        "collection",
        [
            {"id": "T1074.001", "name": "Local Data Staging"},
            {"id": "T1074.002", "name": "Remote Data Staging"},
        ],
    ),
    # ── Command and Control ──
    "T1071": MITRETechnique(
        "T1071",
        "Application Layer Protocol",
        "command_and_control",
        [
            {"id": "T1071.001", "name": "Web Protocols"},
            {"id": "T1071.002", "name": "File Transfer Protocols"},
            {"id": "T1071.003", "name": "Mail Protocols"},
            {"id": "T1071.004", "name": "DNS"},
        ],
    ),
    "T1572": MITRETechnique("T1572", "Protocol Tunneling", "command_and_control", []),
    "T1095": MITRETechnique(
        "T1095", "Non-Application Layer Protocol", "command_and_control", []
    ),
    "T1090": MITRETechnique(
        "T1090",
        "Proxy",
        "command_and_control",
        [
            {"id": "T1090.001", "name": "Internal Proxy"},
            {"id": "T1090.002", "name": "External Proxy"},
            {"id": "T1090.003", "name": "Multi-hop Proxy"},
            {"id": "T1090.004", "name": "Domain Fronting"},
        ],
    ),
    "T1568": MITRETechnique(
        "T1568",
        "Dynamic Resolution",
        "command_and_control",
        [
            {"id": "T1568.001", "name": "Fast Flux DNS"},
            {"id": "T1568.002", "name": "Domain Generation Algorithms"},
            {"id": "T1568.003", "name": "DNS Calculation"},
        ],
    ),
    "T1573": MITRETechnique(
        "T1573",
        "Encrypted Channel",
        "command_and_control",
        [
            {"id": "T1573.001", "name": "Symmetric Cryptography"},
            {"id": "T1573.002", "name": "Asymmetric Cryptography"},
        ],
    ),
    "T1105": MITRETechnique(
        "T1105", "Ingress Tool Transfer", "command_and_control", []
    ),
    # ── Exfiltration ──
    "T1041": MITRETechnique(
        "T1041", "Exfiltration Over C2 Channel", "exfiltration", []
    ),
    "T1567": MITRETechnique(
        "T1567",
        "Exfiltration Over Web Service",
        "exfiltration",
        [
            {"id": "T1567.001", "name": "Exfiltration to Code Repository"},
            {"id": "T1567.002", "name": "Exfiltration to Cloud Storage"},
            {"id": "T1567.003", "name": "Exfiltration to Text Storage Sites"},
        ],
    ),
    "T1020": MITRETechnique("T1020", "Automated Exfiltration", "exfiltration", []),
    "T1011": MITRETechnique(
        "T1011",
        "Exfiltration Over Other Network Medium",
        "exfiltration",
        [{"id": "T1011.001", "name": "Exfiltration Over Bluetooth"}],
    ),
    # ── Impact ──
    "T1485": MITRETechnique("T1485", "Data Destruction", "impact", []),
    "T1486": MITRETechnique("T1486", "Data Encrypted for Impact", "impact", []),
    "T1490": MITRETechnique("T1490", "Inhibit System Recovery", "impact", []),
    "T1496": MITRETechnique("T1496", "Resource Hijacking", "impact", []),
    "T1489": MITRETechnique("T1489", "Service Stop", "impact", []),
    "T1529": MITRETechnique("T1529", "System Shutdown/Reboot", "impact", []),
    "T1565": MITRETechnique(
        "T1565",
        "Data Manipulation",
        "impact",
        [
            {"id": "T1565.001", "name": "Stored Data Manipulation"},
            {"id": "T1565.002", "name": "Transmitted Data Manipulation"},
        ],
    ),
}

TACTIC_ORDER = [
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

TECHNIQUE_MATCHERS: List[Dict[str, Any]] = [
    # ── Reconnaissance ──
    {
        "t": "T1595",
        "p": [r"nmap", r"masscan", r"zmap", r"unicornscan"],
        "c": 0.8,
        "e": "command",
    },
    # ── Initial Access ──
    {
        "t": "T1190",
        "p": [
            r"CVE-\d{4}-\d{4,}",
            r"exploit",
            r"metasploit",
            r"msfconsole",
            r"rce\b",
            r"sqlmap",
            r"nikto",
            r"wpscan",
            r"log4j",
            r"shellshock",
            r"eternalblue",
            r"heartbleed",
            r"bluekeep",
            r"exploit/multi",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1078",
        "p": [
            r"password.*spray",
            r"brute.?force",
            r"hydra",
            r"medusa",
            r"ncrack",
            r"crowbar",
            r"sucrack",
            r"login.*as\s+\w+",
            r"valid.*account",
        ],
        "c": 0.65,
        "e": "command",
    },
    {
        "t": "T1189",
        "p": [r"drive.?by", r"watering.?hole", r"malvertising"],
        "c": 0.5,
        "e": "command",
    },
    {
        "t": "T1566",
        "p": [r"phishing", r"spear.?phish", r"malicious.*(link|attachment)", r"macro"],
        "c": 0.7,
        "e": "command",
    },
    # ── Execution ──
    {
        "t": "T1059",
        "p": [
            r"\b(sh\b|bash\b|zsh\b|dash\b)",
            r"\b(powershell|pwsh|powershell\.exe)\b",
            r"\b(python|python3|perl|ruby|php)\b",
            r"\b(cscript|wscript|mshta)\b",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1204",
        "p": [r"\b(\.exe|\.dll|\.vbs|\.ps1)\s*$", r"./malware", r"./payload"],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1569",
        "p": [
            r"service.*start",
            r"systemctl.*start",
            r"sc\.exe.*start",
            r"launchctl\s+load",
            r"net\s+start\b",
        ],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1203",
        "p": [r"CVE-\d{4}-\d{4,}.*(client|browser|office|pdf|flash)"],
        "c": 0.7,
        "e": "command",
    },
    # ── Persistence ──
    {
        "t": "T1098",
        "p": [
            r"ssh.*authorized_keys",
            r"\.ssh/authorized_keys",
            r"ssh-keygen",
            r"dropbearkey",
            r"useradd",
            r"adduser",
            r"usermod",
            r"net user",
        ],
        "c": 0.8,
        "e": "command",
    },
    {
        "t": "T1136",
        "p": [
            r"useradd\s+[\w-]+",
            r"adduser\s+[\w-]+",
            r"net user.*\/add",
            r"dscl\s+.*create\s+Users",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1543",
        "p": [
            r"systemctl.*enable",
            r"update-rc\.d",
            r"chkconfig.*on",
            r"sc\.exe.*create",
            r"service.*add",
        ],
        "c": 0.8,
        "e": "command",
    },
    {
        "t": "T1547",
        "p": [
            r"reg\s+(add|import).*(CurrentVersion\\Run|Startup)",
            r"Startup\\Programs",
            r"Start Menu\\Programs\\Startup",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1505",
        "p": [
            r"webshell",
            r"shell\.php",
            r"cmd\.asp",
            r"cmd\.jsp",
            r"echo.*<?php",
            r"echo.*script",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1053",
        "p": [
            r"crontab",
            r"cron\.(d|tab)",
            r"@reboot",
            r"@daily",
            r"@weekly",
            r"@monthly",
            r"schtasks",
            r"schtasks\.exe",
            r"at\s+\d+",
        ],
        "c": 0.85,
        "e": "command",
    },
    # ── Privilege Escalation ──
    {
        "t": "T1055",
        "p": [
            r"process.*inject",
            r"dll.*inject",
            r"reflectiv.*dll",
            r"createRemoteThread",
            r"WriteProcessMemory",
            r"ptrace",
            r"process.?hollow",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1068",
        "p": [
            r"privilege.*escalat",
            r"priv.*esc",
            r"elevat.*privilege",
            r"CVE-\d{4}-\d{4,}.*(local|priv)",
        ],
        "c": 0.8,
        "e": "command",
    },
    {
        "t": "T1548",
        "p": [
            r"sudo\b",
            r"chmod\s+u[+]?s",
            r"setuid",
            r"setgid",
            r"bypass.*uac",
            r"bypass.*user.*account",
        ],
        "c": 0.65,
        "e": "command",
    },
    # ── Defense Evasion ──
    {
        "t": "T1562",
        "p": [
            r"iptables\s+(-F|-X|-Z)",
            r"ufw\s+(disable|reset)",
            r"service.*(stop|disable).*(firewall|ufw|iptables|avp|clam)",
            r"kill.*(clamav|sophos|avast|avira)",
            r"systemctl.*stop.*(firewalld|ufw)",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1036",
        "p": [
            r"cp\s+\/bin\/sh\s+",
            r"ln\s+-s\s+\/bin\b",
            r"rename.*(exe|dll)",
            r"move.*(exe|dll|sys)",
            r"icacls.*(exe|dll)",
        ],
        "c": 0.55,
        "e": "command",
    },
    {
        "t": "T1070",
        "p": [
            r"history\s+-c",
            r"rm\s+.*\.bash_history",
            r"cat\s+\/dev\/null.*history",
            r"wevtutil\s+(cl|clear)",
            r"rm\s+.*\.(log|evtx)",
            r"wipe\s+.*(log|history)",
        ],
        "c": 0.8,
        "e": "command",
    },
    {
        "t": "T1027",
        "p": [
            r"base64\s+.*decode",
            r"obfuscat",
            r"packed",
            r"upx\b",
            r"\.encode\(.*decode",
            r"fromchar.*split",
        ],
        "c": 0.65,
        "e": "command",
    },
    {
        "t": "T1140",
        "p": [
            r"certutil.*-decode",
            r"base64\s+-d",
            r"openssl\s+enc\s+-d",
            r"ConvertFrom-SecureString",
        ],
        "c": 0.7,
        "e": "command",
    },
    # ── Credential Access ──
    {
        "t": "T1003",
        "p": [
            r"\b(mimikatz|sekurlsa|lsadump|cachedump|procdump.*lsass|comsvcs.*minidump)",
            r"cat.*\/etc\/(shadow|gshadow|security)",
            r"sam\.(dmp|save|hive)",
            r"impacket.*secretsdump",
            r"wce\.exe",
            r"fgdump",
            r"pwdump",
        ],
        "c": 0.9,
        "e": "command",
    },
    {
        "t": "T1110",
        "p": [
            r"\b(hydra|medusa|ncrack|crowbar|thc-pptp-bruter)\b",
            r"password.*spray",
            r"brute.?force",
            r"credential.*stuff",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1555",
        "p": [
            r"chrome.*Login\s*(Data|Info)",
            r"firefox.*signons",
            r"cookies\.sqlite",
            r"login\.data",
            r"key4\.db",
            r"browser.*password",
            r"credential.*manager",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1552",
        "p": [
            r"grep.*(passw|cred|secret|token)",
            r"find.*(passw|cred|secret)",
            r"cat.*(wp-config|\.env|credentials)",
            r"cat.*\/\.(git-cred|netrc|npmrc)",
            r"reg\s+(save|export).*(sam|system|security)",
        ],
        "c": 0.85,
        "e": "command",
    },
    # ── Discovery ──
    {
        "t": "T1082",
        "p": [
            r"uname\s+(-a|-r|-s)",
            r"hostnamectl",
            r"cat.*os-release",
            r"lscpu",
            r"free\s+-h",
            r"cat.*\/proc\/(cpuinfo|meminfo|version)",
            r"lsb_release",
            r"systeminfo",
            r"cat.*\/etc\/\*release",
        ],
        "c": 0.75,
        "e": "command",
    },
    {
        "t": "T1087",
        "p": [
            r"cat.*\/etc\/passwd",
            r"getent\s+passwd",
            r"compgen\s+-u",
            r"net\s+users\b",
            r"net\s+localgroup\b",
            r"dsquery\s+user",
            r"wmic\s+useraccount",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1069",
        "p": [
            r"groups?\b",
            r"cat.*\/etc\/group",
            r"getent\s+group",
            r"net\s+group\b",
            r"compgen\s+-g",
        ],
        "c": 0.65,
        "e": "command",
    },
    {
        "t": "T1046",
        "p": [r"nmap\s+(-sS|-sT|-sV|-O|-A)", r"masscan", r"zmap", r"unicornscan"],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1049",
        "p": [r"netstat\s+(-an|-rn|anp)", r"ss\s+(-tulpan|-tlnp)", r"lsof\s+-i"],
        "c": 0.8,
        "e": "command",
    },
    {
        "t": "T1016",
        "p": [
            r"ifconfig",
            r"ip\s+(addr|a|route|link)",
            r"route\b",
            r"arp\b",
            r"ip\s+neigh",
            r"cat.*\/etc\/network",
        ],
        "c": 0.75,
        "e": "command",
    },
    {
        "t": "T1057",
        "p": [r"ps\s+(aux|-ef)", r"top\b", r"htop\b", r"pslist\b"],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1033",
        "p": [
            r"whoami",
            r"id\b",
            r"who\b",
            r"w\b",
            r"last\b",
            r"finger\b",
            r"users\b",
            r"logname",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1083",
        "p": [r"ls\s+-la\s+\/", r"find\s+\/.*(-name|-type)", r"dir\s+\/"],
        "c": 0.45,
        "e": "command",
    },
    {
        "t": "T1018",
        "p": [
            r"nbtscan",
            r"nmap\s+-sn",
            r"arp\s+-a",
            r"net\s+view\b",
            r"ping\s+(-\d+\s+)?(10\.|172\.1[6-9]|192\.168)",
        ],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1007",
        "p": [
            r"service\s+--status-all",
            r"systemctl\s+(list-units|status)",
            r"sc\.exe\s+query",
            r"chkconfig\s+--list",
        ],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1518",
        "p": [
            r"dpkg\s+(-l|--list)",
            r"rpm\s+-qa",
            r"apt\s+list",
            r"yum\s+list",
            r"brew\s+list",
            r"wmic\s+product",
        ],
        "c": 0.65,
        "e": "command",
    },
    {
        "t": "T1614",
        "p": [r"locale\b", r"localectl", r"timedatectl", r"cat.*\/etc\/timezone"],
        "c": 0.5,
        "e": "command",
    },
    # ── Lateral Movement ──
    {
        "t": "T1021",
        "p": [
            r"ssh\s+\w+@\d+",
            r"ssh\s+\w+@\w+\.(local|corp)",
            r"psexec",
            r"wmic.*process.*call.*create",
            r"winrm",
            r"invoke-command",
            r"xfreerdp",
            r"rdesktop",
            r"mstsc\b",
            r"smbclient",
            r"net.*use.*\\\\",
        ],
        "c": 0.85,
        "e": "command",
    },
    {
        "t": "T1570",
        "p": [
            r"scp\b",
            r"rsync\b",
            r"curl\s+-O",
            r"wget\b",
            r"certutil.*-urlcache",
            r"bitsadmin.*transfer",
            r"copy.*\\\\",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1550",
        "p": [
            r"pass.?the.?hash",
            r"over.?pass.?hash",
            r"pth\b",
            r"mimikatz.*pth",
            r"sekurlsa.*pth",
        ],
        "c": 0.9,
        "e": "command",
    },
    # ── Collection ──
    {
        "t": "T1005",
        "p": [
            r"cat\s+.*\.(pdf|xls|xlsx|doc|docx|csv|sql|dump|sqlite)",
            r"tar\s+.*home\s+|tar\s+.*etc\s+",
        ],
        "c": 0.5,
        "e": "command",
    },
    {
        "t": "T1074",
        "p": [r"tar\s+(-czf|-zcf)", r"zip\s+-r", r"7z\s+a\b", r"rar\s+a\b"],
        "c": 0.55,
        "e": "command",
    },
    {
        "t": "T1115",
        "p": [r"clipboard", r"Get-Clipboard", r"xclip", r"pbpaste", r"clip\.exe"],
        "c": 0.7,
        "e": "command",
    },
    # ── Command and Control ──
    {
        "t": "T1071",
        "p": [
            r"curl\s+(http|https|ftp)",
            r"wget\s+(http|https|ftp)",
            r"nc\s+.*(-e|exec)",
            r"ncat\b",
            r"powercat",
            r"socat",
        ],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1572",
        "p": [
            r"chisel",
            r"frp\b",
            r"frpc",
            r"frps",
            r"ngrok\b",
            r"bore\b",
            r"ssh\s+(-L|-R|-D)\s+\d+",
            r"socat.*tcp",
        ],
        "c": 0.75,
        "e": "command",
    },
    {
        "t": "T1090",
        "p": [
            r"proxychains",
            r"proxy.*chain",
            r"tor\b",
            r"torsocks",
            r"ssh\s+-D\s+\d+",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1568",
        "p": [
            r"dga\b",
            r"domain.?generation.?algorithm",
            r"fast.?flux",
            r"random.*(domain|subdomain)",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1105",
        "p": [
            r"wget\s+",
            r"curl\s+.*(-o|-O)",
            r"certutil.*-urlcache",
            r"bitsadmin.*transfer",
            r"iwr\b",
            r"invoke-webrequest",
            r"urlcache.*\/f\s+",
        ],
        "c": 0.7,
        "e": "command",
    },
    {
        "t": "T1095",
        "p": [
            r"nc\s+(-v|-w)",
            r"ncat\s+",
            r"socat\s+.*tcp",
            r"raw.*socket",
            r"sendudp",
            r"sendtcp",
        ],
        "c": 0.55,
        "e": "command",
    },
    # ── Exfiltration ──
    {
        "t": "T1041",
        "p": [r"curl\s+(-F|--form)", r"curl\s+.*-d\s+@", r"wget.*--post"],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1567",
        "p": [
            r"rclone\s+(copy|sync)",
            r"aws\s+s3\s+(cp|sync)",
            r"gsutil\s+(cp|sync)",
            r"az\s+storage\s+blob",
            r"megacmd",
            r"gdrive\b",
        ],
        "c": 0.75,
        "e": "command",
    },
    # ── Impact ──
    {
        "t": "T1486",
        "p": [
            r"cipher\s+/e",
            r"encrypt",
            r"openssl\s+enc\s+-aes",
            r"gpg\s+--symmetric",
            r"gpg\s+--encrypt",
        ],
        "c": 0.6,
        "e": "command",
    },
    {
        "t": "T1490",
        "p": [
            r"vssadmin.*delete.*shadow",
            r"diskshadow.*delete",
            r"bcdedit.*bootstatuspolicy",
            r"wbadmin.*delete",
            r"wmic.*shadowcopy.*delete",
            r"wevtutil.*cl",
        ],
        "c": 0.95,
        "e": "command",
    },
    {
        "t": "T1496",
        "p": [r"xmrig", r"minerd", r"ccminer", r"ethminer", r"stratum.*tcp"],
        "c": 0.9,
        "e": "command",
    },
    {
        "t": "T1489",
        "p": [
            r"service.*stop\b",
            r"systemctl.*stop\b",
            r"kill\s+-9\s+",
            r"sc\.exe.*stop",
            r"net\s+stop\b",
        ],
        "c": 0.55,
        "e": "command",
    },
    {
        "t": "T1529",
        "p": [
            r"shutdown\s+(-r|-h|-P)",
            r"reboot\b",
            r"halt\b",
            r"poweroff\b",
            r"init\s+(0|6)",
        ],
        "c": 0.65,
        "e": "command",
    },
]


class MITREAttackMapper(MITREMapper):
    def __init__(self, config: Optional[IntelligenceConfig] = None) -> None:
        super().__init__(config)

    async def initialize(self) -> None:
        self.logger.info(
            "MITREAttackMapper initialised (%d techniques, %d matchers, %d tactics)",
            len(TECHNIQUE_DB),
            len(TECHNIQUE_MATCHERS),
            len(TACTIC_ORDER),
        )

    async def shutdown(self) -> None:
        self.logger.info("MITREAttackMapper shut down")

    async def map_behavior(
        self,
        event_type: str,
        data: Dict[str, Any],
        raw: str,
    ) -> Optional[MITREMapping]:
        text = raw or " ".join(f"{k}={v}" for k, v in data.items())
        for matcher in TECHNIQUE_MATCHERS:
            tid = matcher["t"]
            technique = TECHNIQUE_DB.get(tid)
            if technique is None:
                continue

            for pattern in matcher["p"]:
                if re.search(pattern, text, re.IGNORECASE):
                    sub_id = technique.subs[0]["id"] if technique.subs else ""
                    sub_name = technique.subs[0]["name"] if technique.subs else ""
                    return MITREMapping(
                        technique_id=technique.id,
                        technique_name=technique.name,
                        sub_technique_id=sub_id,
                        sub_technique_name=sub_name,
                        tactic=technique.tactic,
                        confidence=matcher["c"],
                        evidence=[f"[{matcher['e']}] {text[:200]}"],
                        source_event=event_type,
                    )
        return None

    async def build_attack_chain(
        self,
        session_id: str,
        events: List[Dict[str, Any]],
    ) -> AttackChain:
        mappings: List[MITREMapping] = []
        seen_techniques: Set[str] = set()

        for event in events:
            event_type = event.get("event_type", event.get("action_type", "unknown"))
            data = event.get("data", {})
            raw = event.get("raw", "")

            mapping = await self.map_behavior(event_type, data, raw)
            if mapping is not None:
                key = mapping["technique_id"]
                if key not in seen_techniques:
                    seen_techniques.add(key)
                    mappings.append(mapping)

        ordered_phases = [
            p for p in TACTIC_ORDER if p in {m["tactic"] for m in mappings}
        ]
        unique_tactics = list({m["tactic"] for m in mappings})

        return AttackChain(
            session_id=session_id,
            mappings=mappings,
            ordered_phases=ordered_phases,
            total_techniques=len(mappings),
            unique_tactics=unique_tactics,
        )
