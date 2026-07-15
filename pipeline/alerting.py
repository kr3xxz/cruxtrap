"""Webhook dispatcher for Slack/Discord/Email with dedup, aggregation, and configurable thresholds."""

import os
import json
import asyncio
import logging
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, List
from collections import defaultdict

import aiohttp

logger = logging.getLogger("pipeline.alerting")

SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")

# Email alert config
SMTP_HOST = os.environ.get("ALERT_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("ALERT_SMTP_PORT", 587))
SMTP_USER = os.environ.get("ALERT_SMTP_USER", "")
SMTP_PASS = os.environ.get("ALERT_SMTP_PASS", "")
EMAIL_FROM = os.environ.get("ALERT_EMAIL_FROM", "cruxtrap@localhost")
EMAIL_TO = os.environ.get("ALERT_EMAIL_TO", "")

# Minimum severity to dispatch alerts (info, low, medium, high, critical)
MIN_ALERT_SEVERITY = os.environ.get("ALERT_MIN_SEVERITY", "medium").lower()
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

DEDUP_COOLDOWN = timedelta(minutes=15)
AGGREGATION_WINDOW = timedelta(minutes=5)


class AlertDispatcher:
    def __init__(self):
        self.slack_url = SLACK_WEBHOOK_URL
        self.discord_url = DISCORD_WEBHOOK_URL
        self._dedup_cache: Dict[str, datetime] = {}
        self._aggregation_buffer: Dict[str, List[dict]] = defaultdict(list)
        self._session: Optional[aiohttp.ClientSession] = None

    async def ensure_session(self):
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()

    def _dedup_key(self, alert: dict) -> str:
        ip = str(alert.get("src_ip", "unknown"))
        technique = str(
            alert.get("data", {}).get(
                "event_type", alert.get("event_type", "unknown")
            )
        )
        return f"{ip}:{technique}"

    def _should_dispatch(self, alert: dict) -> bool:
        severity = str(alert.get("severity", "info")).lower()
        min_level = SEVERITY_ORDER.get(MIN_ALERT_SEVERITY, 3)
        if SEVERITY_ORDER.get(severity, 1) < min_level:
            return False

        key = self._dedup_key(alert)
        now = datetime.now(timezone.utc)

        if key in self._dedup_cache:
            if now - self._dedup_cache[key] < DEDUP_COOLDOWN:
                return False

        self._dedup_cache[key] = now
        return True

    def _aggregation_key(self, alert: dict) -> str:
        ip = str(alert.get("src_ip", "unknown"))
        return f"agg:{ip}"

    def _should_aggregate(self, alert: dict) -> Optional[str]:
        """Returns the aggregation key if the alert should be aggregated, None otherwise."""
        key = self._aggregation_key(alert)
        now = datetime.now(timezone.utc)

        if key in self._aggregation_buffer:
            first_alert_time = self._aggregation_buffer[key][0].get("_first_seen", now)
            if now - first_alert_time < AGGREGATION_WINDOW:
                return key

        return None

    def _flush_aggregation(self, key: str):
        self._aggregation_buffer.pop(key, None)

    async def dispatch(self, alert: dict):
        if not self.slack_url and not self.discord_url and not EMAIL_TO:
            logger.info(
                f"Alert (no channel configured): {alert.get('raw', alert.get('event_type', 'unknown'))}"
            )
            return

        if not self._should_dispatch(alert):
            return

        await self.ensure_session()

        severity = str(alert.get("severity", "info")).upper()
        event_type = str(alert.get("event_type", "unknown"))
        ip = str(alert.get("src_ip", "0.0.0.0"))
        honeypot = str(alert.get("honeypot", "unknown"))
        raw = str(alert.get("raw", "No details"))
        attack_type = str(alert.get("attack_type", ""))
        tool_name = str(alert.get("tool_name", ""))
        timestamp = alert.get("timestamp", datetime.now(timezone.utc).isoformat())

        agg_key = self._should_aggregate(alert)
        if agg_key:
            self._aggregation_buffer[agg_key].append({
                "event_type": event_type,
                "attack_type": attack_type,
                "tool_name": tool_name,
                "raw": raw,
                "timestamp": timestamp,
            })
            self._aggregation_buffer[agg_key][0]["_first_seen"] = (
                self._aggregation_buffer[agg_key][0].get("_first_seen")
                or datetime.now(timezone.utc)
            )

            if len(self._aggregation_buffer[agg_key]) >= 10:
                count = len(self._aggregation_buffer[agg_key])
                message = (
                    f"📊 *Aggregated Alert* | Severity: *{severity.upper()}*"
                    f"\n• Source IP: {ip}"
                    f"\n• Honeypot: {honeypot}"
                    f"\n• Events in last 5 min: {count}"
                    f"\n• Attack types: {list(set(a.get('attack_type', '') for a in self._aggregation_buffer[agg_key] if a.get('attack_type')))}"
                    f"\n• Tools: {list(set(a.get('tool_name', '') for a in self._aggregation_buffer[agg_key] if a.get('tool_name')))}"
                    f"\n• First seen: {self._aggregation_buffer[agg_key][0]['timestamp']}"
                )
                self._flush_aggregation(agg_key)
                await self._send_all_channels(severity, message, ip)
            else:
                return
            return

        message = self._build_message(severity, event_type, ip, honeypot, raw, attack_type, tool_name, timestamp)

        if self.slack_url:
            await self._send_slack(message)
        if self.discord_url:
            await self._send_discord(message, severity)
        if EMAIL_TO:
            await self._send_email(severity, event_type, ip, honeypot, raw, attack_type, timestamp)

    def _build_message(self, severity: str, event_type: str, ip: str, honeypot: str,
                       raw: str, attack_type: str, tool_name: str, timestamp: str) -> str:
        emoji = {
            "critical": "🔥", "high": "🚨", "medium": "⚠️",
            "low": "ℹ️", "info": "ℹ️",
        }.get(severity, "ℹ️")

        msg = (
            f"{emoji} *Honeypot Alert* | Severity: *{severity.upper()}*"
            f"\n• Type: {event_type}"
            f"\n• Honeypot: {honeypot}"
            f"\n• Source IP: {ip}"
        )
        if attack_type:
            msg += f"\n• Attack: {attack_type}"
        if tool_name:
            msg += f"\n• Tool: {tool_name}"
        msg += f"\n• Time: {timestamp}"
        msg += f"\n• Details: {raw[:500]}"
        return msg

    async def _send_all_channels(self, severity: str, message: str, ip: str):
        if self.slack_url:
            await self._send_slack(message)
        if self.discord_url:
            await self._send_discord(message, severity)
        if EMAIL_TO:
            await self._send_email(severity, "aggregated", ip, "multi", message, "", datetime.now(timezone.utc).isoformat())

    async def _send_slack(self, message: str):
        try:
            payload = {"text": message}
            async with self._session.post(
                self.slack_url, json=payload, timeout=10
            ) as resp:
                if resp.status != 200:
                    logger.error(f"Slack webhook returned {resp.status}")
        except Exception as e:
            logger.error(f"Slack dispatch failed: {e}")

    async def _send_discord(self, message: str, severity: str = "info"):
        try:
            color_map = {"critical": 0xFF0000, "high": 0xFF4500, "medium": 0xFFA500, "low": 0xFFFF00, "info": 0x00FF00}
            color = color_map.get(severity, 0xFFA500)
            payload = {
                "embeds": [
                    {
                        "description": message,
                        "color": color,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            }
            async with self._session.post(
                self.discord_url, json=payload, timeout=10
            ) as resp:
                if resp.status not in (204, 200):
                    logger.error(f"Discord webhook returned {resp.status}")
        except Exception as e:
            logger.error(f"Discord dispatch failed: {e}")

    async def _send_email(self, severity: str, event_type: str, ip: str,
                          honeypot: str, raw: str, attack_type: str, timestamp: str):
        if not SMTP_HOST or not EMAIL_TO:
            return
        try:
            subject = f"[CruxTrap] {severity.upper()} - {event_type} from {ip}"
            body = (
                f"Severity: {severity.upper()}\n"
                f"Event Type: {event_type}\n"
                f"Honeypot: {honeypot}\n"
                f"Source IP: {ip}\n"
                f"Attack Type: {attack_type or 'N/A'}\n"
                f"Timestamp: {timestamp}\n"
                f"Details: {raw[:1000]}\n"
            )
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = EMAIL_FROM
            msg["To"] = EMAIL_TO

            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: self._send_email_sync(msg),
            )
        except Exception as e:
            logger.error(f"Email dispatch failed: {e}")

    def _send_email_sync(self, msg: MIMEText):
        try:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
                server.starttls()
                if SMTP_USER and SMTP_PASS:
                    server.login(SMTP_USER, SMTP_PASS)
                server.send_message(msg)
            logger.info(f"Alert email sent to {EMAIL_TO}")
        except Exception as e:
            logger.error(f"Email send failed: {e}")

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()