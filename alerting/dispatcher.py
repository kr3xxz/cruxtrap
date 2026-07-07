"""Alert dispatcher that evaluates events and runs playbooks."""
import os
import json
import logging
import asyncio
from datetime import datetime, timezone
from typing import Optional

from alerting.engine import RuleEngine
from alerting.playbooks.block_ip import block_ip
from alerting.playbooks.alert_slack import send_slack_alert

logger = logging.getLogger(__name__)


class AlertDispatcher:
    """Central alert dispatcher: evaluate events, trigger rules, run playbooks."""

    def __init__(self, rules_dir: Optional[str] = None):
        self.engine = RuleEngine(rules_dir)
        self.alert_log: list[dict] = []

    async def process_event(self, event: dict) -> list[dict]:
        """Process an event through the rule engine and run playbooks."""
        alerts = self.engine.evaluate(event)
        for alert in alerts:
            self.alert_log.append(alert)
            await self._execute_playbooks(alert)
        return alerts

    async def _execute_playbooks(self, alert: dict):
        """Execute response actions defined in the alert."""
        responses = alert.get("response", [])
        tasks = []
        for action in responses:
            if isinstance(action, dict):
                if action.get("block_ip"):
                    tasks.append(block_ip(alert["src_ip"]))
                if action.get("alert_slack"):
                    tasks.append(send_slack_alert(alert))
                if action.get("alert_discord"):
                    tasks.append(self._send_discord(alert))
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"Playbook {i} failed: {result}")

    async def _send_discord(self, alert: dict) -> bool:
        """Send alert to Discord webhook."""
        webhook = os.environ.get("DISCORD_WEBHOOK_URL", "")
        if not webhook:
            return False
        try:
            import aiohttp
            embed = {
                "title": f"🚨 CRUXTRAP Alert: {alert['rule_title']}",
                "color": 0xFF0000 if alert['level'] == 'critical' else 0xFFA500,
                "fields": [
                    {"name": "Level", "value": alert['level'].upper(), "inline": True},
                    {"name": "Rule", "value": alert['rule_id'], "inline": True},
                    {"name": "Source IP", "value": alert['src_ip'], "inline": True},
                    {"name": "Honeypot", "value": alert['honeypot'], "inline": True},
                    {"name": "Event", "value": alert['event_type'], "inline": True},
                ],
                "timestamp": alert['timestamp'],
            }
            async with aiohttp.ClientSession() as session:
                async with session.post(webhook, json={"embeds": [embed]}) as resp:
                    return resp.status == 204
        except Exception as e:
            logger.error(f"Discord alert failed: {e}")
            return False

    def get_recent_alerts(self, limit: int = 50) -> list[dict]:
        """Return recent alerts."""
        return self.alert_log[-limit:]
