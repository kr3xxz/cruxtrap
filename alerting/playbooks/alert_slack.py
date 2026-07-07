"""Playbook: Send alert to Slack webhook."""

import os
import logging
import aiohttp

logger = logging.getLogger(__name__)

SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")


async def send_slack_alert(alert: dict) -> bool:
    """Send an alert to Slack via webhook."""
    if not SLACK_WEBHOOK_URL:
        logger.debug("No Slack webhook configured")
        return False
    try:
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 CRUXTRAP Alert: {alert['rule_title']}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Level:* {alert['level'].upper()}"},
                    {"type": "mrkdwn", "text": f"*Rule:* `{alert['rule_id']}`"},
                    {"type": "mrkdwn", "text": f"*Source IP:* `{alert['src_ip']}`"},
                    {"type": "mrkdwn", "text": f"*Honeypot:* {alert['honeypot']}"},
                    {"type": "mrkdwn", "text": f"*Event:* {alert['event_type']}"},
                    {"type": "mrkdwn", "text": f"*Time:* {alert['timestamp']}"},
                ],
            },
        ]
        async with aiohttp.ClientSession() as session:
            async with session.post(SLACK_WEBHOOK_URL, json={"blocks": blocks}) as resp:
                return resp.status == 200
    except Exception as e:
        logger.error(f"Slack alert failed: {e}")
        return False
