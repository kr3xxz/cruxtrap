"""Canary token management."""

import uuid
from typing import Optional

TOKEN_PREFIXES: dict[str, str] = {
    "dns": "dns-",
    "http": "http-",
    "web": "web-",
    "email": "email-",
    "file": "file-",
    "aws_key": "aws-",
    "database": "db-",
    "api_key": "api-",
    "secret": "secret-",
    "token": "tok-",
}


def generate_token(token_type: Optional[str] = None) -> str:
    prefix = TOKEN_PREFIXES.get(token_type, "") if token_type else ""
    return prefix + uuid.uuid4().hex[:24]


class CanaryManager:
    def __init__(self) -> None:
        self._tokens: dict[str, dict] = {}

    def initialize_tokens(self) -> list[dict]:
        tokens = [
            {"token": generate_token("dns"), "type": "dns"},
            {"token": generate_token("http"), "type": "http"},
            {"token": generate_token("web"), "type": "web"},
        ]
        for t in tokens:
            self._tokens[t["token"]] = t
        return tokens

    def check_token(self, token: str) -> Optional[dict]:
        return self._tokens.get(token)

    def trigger_token(self, token: str, source_ip: str = "") -> dict:
        self._tokens.pop(token, None)
        return {
            "is_canary_trigger": True,
            "severity": "critical",
            "token": token,
            "source_ip": source_ip,
        }