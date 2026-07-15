"""MITRE ATT&CK TTP mapping for honeypot events."""

from typing import Dict, List, Optional, Any

# MITRE ATT&CK mappings
ATTACK_MAP = {
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force to gain access to accounts.",
    },
    "ssh_brute_force": {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries may use password guessing to gain access to accounts via SSH.",
    },
    "sql_injection": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "sub_technique": "SQL Injection",
        "description": "Adversaries may exploit SQL injection vulnerabilities in public-facing applications.",
    },
    "sql_injection_attempt": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "SQL injection attempt against public-facing application.",
    },
    "port_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "Adversaries may scan networks for available services.",
    },
    "credential_stuffing": {
        "technique_id": "T1110.004",
        "technique_name": "Credential Stuffing",
        "tactic": "Credential Access",
        "description": "Adversaries may use credentials obtained from breaches to access accounts.",
    },
    "vulnerability_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "Automated vulnerability scanning of network services.",
    },
    "botnet_beacon": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Botnet beaconing to C2 infrastructure.",
    },
    "directory_traversal": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "sub_technique": "Directory Traversal",
        "description": "Directory traversal attempt on web application.",
    },
    "ransomware_probe": {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Ransomware-related probing activity.",
    },
    "data_exfiltration": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Data exfiltration attempt detected.",
    },
    "smb_probe": {
        "technique_id": "T1210",
        "technique_name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "description": "SMB protocol exploitation attempt.",
    },
    "smb_ntlm_capture": {
        "technique_id": "T1557.001",
        "technique_name": "LLMNR/NBT-NS Poisoning and SMB Relay",
        "tactic": "Credential Access",
        "description": "NTLM credential capture via SMB.",
    },
    "ntlm_capture": {
        "technique_id": "T1557.001",
        "technique_name": "LLMNR/NBT-NS Poisoning and SMB Relay",
        "tactic": "Credential Access",
        "description": "NTLM credential capture attempt.",
    },
    "canary_access": {
        "technique_id": "T1005",
        "technique_name": "Data from Local System",
        "tactic": "Collection",
        "description": "Canary token file accessed by attacker.",
    },
    "canary_triggered": {
        "technique_id": "T1530",
        "technique_name": "Data from Cloud Storage",
        "tactic": "Collection",
        "description": "Canary token triggered - confirmed unauthorized access.",
    },
    "redis_command": {
        "technique_id": "T1210",
        "technique_name": "Exploitation of Remote Services",
        "tactic": "Lateral Movement",
        "description": "Redis service probe/exploitation attempt.",
    },
    "ftp_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "FTP authentication attempt.",
    },
    "telnet_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Telnet authentication attempt.",
    },
    "mysql_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "MySQL authentication attempt.",
    },
    "path_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "HTTP path scanning/probing.",
    },
    "xmlrpc_scan": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "WordPress XML-RPC scan/exploitation attempt.",
    },
    "admin_ajax_probe": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "WordPress admin-ajax.php probe.",
    },
    "payload_delivery": {
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File",
        "tactic": "Execution",
        "description": "Malicious file upload or payload delivery.",
    },
    "credential_access": {
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Credential dumping or password file access.",
    },
    "anonymous_login": {
        "technique_id": "T1078.001",
        "technique_name": "Default Accounts",
        "tactic": "Defense Evasion",
        "description": "Login using default or guest accounts.",
    },
}

HONEYPOT_TECHNIQUE_MAP = {
    "ssh": "ssh_brute_force",
    "http": "path_scan",
    "ftp": "ftp_login",
    "mysql": "mysql_login",
    "telnet": "telnet_login",
    "rdp": "ntlm_capture",
    "smb": "smb_probe",
    "redis": "redis_command",
}

TACTICS_MATRIX = {
    "Initial Access": [
        "T1190",  # Exploit Public-Facing Application
    ],
    "Execution": [
        "T1204.002",  # User Execution: Malicious File
    ],
    "Persistence": [],
    "Privilege Escalation": [],
    "Defense Evasion": [
        "T1078.001",  # Default Accounts
    ],
    "Credential Access": [
        "T1003",  # OS Credential Dumping
        "T1110",  # Brute Force
        "T1110.001",  # Password Guessing
        "T1110.004",  # Credential Stuffing
        "T1557.001",  # LLMNR/NBT-NS Poisoning and SMB Relay
    ],
    "Discovery": [
        "T1046",  # Network Service Scanning
    ],
    "Lateral Movement": [
        "T1210",  # Exploitation of Remote Services
    ],
    "Collection": [
        "T1005",  # Data from Local System
        "T1530",  # Data from Cloud Storage
    ],
    "Command and Control": [
        "T1071",  # Application Layer Protocol
    ],
    "Exfiltration": [
        "T1048",  # Exfiltration Over Alternative Protocol
    ],
    "Impact": [
        "T1486",  # Data Encrypted for Impact
    ],
}


def map_event_to_mitre(event_type: str, honeypot: str = "") -> Dict[str, str]:
    """Map an event to MITRE ATT&CK technique."""
    # Direct match first
    if event_type in ATTACK_MAP:
        mapping = ATTACK_MAP[event_type]
        return {
            "mitre_technique_id": mapping["technique_id"],
            "mitre_technique_name": mapping["technique_name"],
            "mitre_tactic": mapping["tactic"],
        }

    # Try honeypot-based mapping
    if honeypot in HONEYPOT_TECHNIQUE_MAP:
        mapped_type = HONEYPOT_TECHNIQUE_MAP[honeypot]
        if mapped_type in ATTACK_MAP:
            mapping = ATTACK_MAP[mapped_type]
            return {
                "mitre_technique_id": mapping["technique_id"],
                "mitre_technique_name": mapping["technique_name"],
                "mitre_tactic": mapping["tactic"],
            }

    # Default
    return {
        "mitre_technique_id": "",
        "mitre_technique_name": "",
        "mitre_tactic": "",
    }


def get_mitre_matrix() -> Dict[str, List[Dict[str, Any]]]:
    """Get MITRE ATT&CK matrix with counts."""
    matrix = {}
    for tactic, techniques in TACTICS_MATRIX.items():
        matrix[tactic] = []
        for tech_id in techniques:
            # Find the matching technique
            for event_type, mapping in ATTACK_MAP.items():
                if mapping["technique_id"] == tech_id:
                    matrix[tactic].append(
                        {
                            "technique_id": tech_id,
                            "technique_name": mapping["technique_name"],
                            "tactic": tactic,
                            "count": 0,
                        }
                    )
                    break
    return matrix


def get_technique_from_event_type(event_type: str) -> Optional[Dict[str, str]]:
    if event_type in ATTACK_MAP:
        return ATTACK_MAP[event_type]
    return None
