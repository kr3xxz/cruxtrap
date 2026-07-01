"""Canary token generator + beacon-trigger handler."""
import os
import uuid
import json
import logging
from datetime import datetime
from typing import Optional, Dict, Any

logger = logging.getLogger("pipeline.canary")

TOKEN_PREFIXES = {
    "aws_key": "HP-aws-",
    "api_key": "HP-api-",
    "db_url": "HP-db-",
    "auth_token": "HP-auth-",
    "ftp_cred": "HP-ftp-",
    "ssh_key": "HP-ssh-",
    "http_key": "HP-http-",
    "smb_key": "HP-smb-",
}


def generate_token(token_type: str = "api_key") -> str:
    prefix = TOKEN_PREFIXES.get(token_type, "HP-tok-")
    return f"{prefix}{uuid.uuid4().hex[:16]}"


TOKEN_LOCATIONS = {
    "http": [
        {"token_type": "http_key", "location": "/wp-config.php.bak", "description": "Fake WordPress config backup"},
    ],
    "ftp": [
        {"token_type": "ftp_cred", "location": "/backup/db_backup.sql", "description": "Fake database backup with credentials"},
        {"token_type": "ftp_cred", "location": "/passwords.txt", "description": "Fake password file"},
    ],
    "smb": [
        {"token_type": "smb_key", "location": "AWS_Keys/share", "description": "Fake AWS credentials share"},
    ],
}


class CanaryManager:
    def __init__(self):
        self.tokens: Dict[str, dict] = {}

    def initialize_tokens(self) -> list:
        tokens = []
        for honeypot, locations in TOKEN_LOCATIONS.items():
            for loc in locations:
                token_str = generate_token(loc["token_type"])
                token_info = {
                    "id": str(uuid.uuid4()),
                    "token": token_str,
                    "token_type": loc["token_type"],
                    "honeypot": honeypot,
                    "location": loc["location"],
                    "description": loc["description"],
                    "is_triggered": False,
                    "created_at": datetime.utcnow().isoformat(),
                }
                self.tokens[token_str] = token_info
                tokens.append(token_info)
                logger.info(f"Generated canary token: {token_str} -> {honeypot}:{loc['location']}")
        return tokens

    def check_token(self, data: str) -> Optional[dict]:
        for token_str, token_info in self.tokens.items():
            if token_str in data:
                return token_info
        return None

    def trigger_token(self, token_str: str, ip: str, event_id: str = "") -> dict:
        token_info = self.tokens.get(token_str)
        if not token_info:
            return {"error": "token_not_found"}

        token_info["is_triggered"] = True
        token_info["triggered_at"] = datetime.utcnow().isoformat()
        token_info["triggered_by_ip"] = ip
        token_info["trigger_event_id"] = event_id

        alert = {
            "timestamp": datetime.utcnow().isoformat(),
            "honeypot": token_info["honeypot"],
            "event_type": "canary_triggered",
            "src_ip": ip,
            "severity": "critical",
            "is_canary_trigger": True,
            "data": {
                "canary_token": token_str,
                "token_type": token_info["token_type"],
                "location": token_info["location"],
                "description": token_info["description"],
            },
            "raw": f"CANARY TRIGGERED: {token_info['token_type']} at {token_info['location']} by {ip}",
        }
        logger.warning(f"Canary token triggered: {token_str} by {ip}")
        return alert

    def get_tokens(self, triggered_only: bool = False) -> list:
        if triggered_only:
            return [t for t in self.tokens.values() if t["is_triggered"]]
        return list(self.tokens.values())

    def get_triggered_events(self) -> list:
        return [t for t in self.tokens.values() if t["is_triggered"]]
