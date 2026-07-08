"""Replay engine — detection categories for session replay analysis."""

DETECTION_CATEGORIES: dict[str, dict] = {
    "network_ioc": {
        "patterns": [
            r"wget\s+http",
            r"curl\s+-O\s+http",
            r"curl\s+http",
            r"nc\s+-e",
            r"ncat\s+",
        ],
        "weight": 0.25,
    },
    "file_access": {
        "patterns": [
            r"cat\s+/etc/passwd",
            r"cat\s+/etc/shadow",
            r"chmod\s+\+x",
            r"chown\s+",
            r"touch\s+",
        ],
        "weight": 0.1,
    },
    "persistence": {
        "patterns": [
            r"crontab",
            r"@reboot",
            r"systemctl\s+enable",
            r"update-rc\.d",
            r"\.bashrc",
            r"\.profile",
        ],
        "weight": 0.15,
    },
    "recon": {
        "patterns": [
            r"whoami",
            r"id\b",
            r"uname\s+-a",
            r"ifconfig",
            r"ip\s+addr",
            r"ps\s+aux",
            r"netstat",
            r"find\s+/",
        ],
        "weight": 0.15,
    },
    "lateral_movement": {
        "patterns": [
            r"ssh\s+root@",
            r"ssh\s+\w+@",
            r"wmic\s+/node:",
            r"psexec",
            r"scp\s+",
        ],
        "weight": 0.15,
    },
    "code_execution": {
        "patterns": [
            r"python\s+-c",
            r"bash\s+-c",
            r"sh\s+-c",
            r"perl\s+-e",
            r"ruby\s+-e",
        ],
        "weight": 0.15,
    },
    "tool_signature": {
        "patterns": [
            r"nmap\s+-sV",
            r"nmap\s+-A",
            r"sqlmap\s+",
            r"hydra\s+",
            r"medusa\s+",
            r"nikto\s+",
        ],
        "weight": 0.3,
    },
}