"""Webhook dispatcher for Slack/Discord with dedup + cooldown."""
import os
import json
import logging
import asyncio
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from collections import defaultdict

import aiohttp

logger = logging.getLogger("pipeline.alerting")

SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")

DEDUP_COOLDOWN = timedelta(minutes=15)


class AlertDispatcher:
    def __init__(self):
        self.slack_url = SLACK_WEBHOOK_URL
        self.discord_url = DISCORD_WEBHOOK_URL
        self._dedup_cache: Dict[str, datetime] = {}
        self._session: Optional[aiohttp.ClientSession] = None

    async def ensure_session(self):
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()

    def _dedup_key(self, alert: dict) -> str:
        """Create a dedup key from attacker IP + technique."""
        ip = alert.get("src_ip", "unknown")
        technique = alert.get("data", {}).get("event_type", alert.get("event_type", "unknown"))
        return f"{ip}:{technique}"

    def _should_dispatch(self, alert: dict) -> bool:
        key = self._dedup_key(alert)
        now = datetime.utcnow()

        # Canary triggers always dispatch
        if alert.get("is_canary_trigger"):
            return True

        if key in self._dedup_cache:
            if now - self._dedup_cache[key] < DEDUP_COOLDOWN:
                logger.debug(f"Dedup suppressed alert: {key}")
                return False

        self._dedup_cache[key] = now
        return True

    async def dispatch(self, alert: dict):
        if not self.slack_url and not self.discord_url:
            logger.info(f"Alert (no webhook configured): {alert.get('raw', alert.get('event_type', 'unknown'))}")
            return

        if not self._should_dispatch(alert):
            return

        await self.ensure_session()

        severity = alert.get("severity", "info")
        emoji = {
            "critical": "🔥",
            "high": "🚨",
            "medium": "⚠️",
            "low": "ℹ️",
            "info": "ℹ️",
        }.get(severity, "ℹ️")

        event_type = alert.get("event_type", "unknown")
        ip = alert.get("src_ip", "0.0.0.0")
        honeypot = alert.get("honeypot", "unknown")
        raw = alert.get("raw", "No details")
        timestamp = alert.get("timestamp", datetime.utcnow().isoformat())

        canary_info = ""
        if alert.get("is_canary_trigger"):
            canary_data = alert.get("data", {})
            canary_info = f"\nToken: {canary_data.get('canary_token', 'N/A')}\nLocation: {canary_data.get('location', 'N/A')}"

        message = (
            f"{emoji} *Honeypot Alert* | Severity: *{severity.upper()}*"
            f"\n• Type: {event_type}"
            f"\n• Honeypot: {honeypot}"
            f"\n• Source IP: {ip}"
            f"\n• Time: {timestamp}"
            f"\n• Details: {raw}"
            f"{canary_info}"
        )

        if self.slack_url:
            await self._send_slack(message)
        if self.discord_url:
            await self._send_discord(message)

    async def _send_slack(self, message: str):
        try:
            payload = {"text": message}
            async with self._session.post(self.slack_url, json=payload, timeout=10) as resp:
                if resp.status != 200:
                    logger.error(f"Slack webhook returned {resp.status}")
        except Exception as e:
            logger.error(f"Slack dispatch failed: {e}")

    async def _send_discord(self, message: str):
        try:
            color = 0xFF0000 if "CRITICAL" in message or "HIGH" in message else 0xFFA500
            payload = {
                "embeds": [{
                    "description": message,
                    "color": color,
                    "timestamp": datetime.utcnow().isoformat(),
                }]
            }
            async with self._session.post(self.discord_url, json=payload, timeout=10) as resp:
                if resp.status != 204 and resp.status != 200:
                    logger.error(f"Discord webhook returned {resp.status}")
        except Exception as e:
            logger.error(f"Discord dispatch failed: {e}")

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
