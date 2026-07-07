"""Sigma-style rule evaluation engine for CRUXTRAP alerting."""

import os
import yaml
import glob
import logging
import hashlib
from datetime import datetime, timezone
from collections import defaultdict
from typing import Optional

logger = logging.getLogger(__name__)


class RuleEngine:
    """Evaluates events against YAML rule definitions."""

    def __init__(self, rules_dir: Optional[str] = None):
        self.rules_dir = rules_dir or os.path.join(os.path.dirname(__file__), "rules")
        self.rules: list[dict] = []
        self._load_rules()
        self._counters: dict[str, dict] = defaultdict(lambda: defaultdict(int))
        self._dedup: set[str] = set()

    def _load_rules(self):
        """Load all YAML rule files from the rules directory."""
        pattern = os.path.join(self.rules_dir, "*.yaml")
        for path in glob.glob(pattern):
            try:
                with open(path) as f:
                    rule = yaml.safe_load(f)
                    if rule and rule.get("title"):
                        self.rules.append(rule)
                        logger.info(
                            f"Loaded rule: {rule['title']} ({rule.get('id', '?')})"
                        )
            except Exception as e:
                logger.warning(f"Failed to load rule {path}: {e}")
        logger.info(f"Loaded {len(self.rules)} rules")

    def evaluate(self, event: dict) -> list[dict]:
        """Evaluate an event against all rules. Returns list of triggered alerts."""
        alerts = []
        for rule in self.rules:
            alert = self._match_rule(rule, event)
            if alert:
                alerts.append(alert)
        return alerts

    def _match_rule(self, rule: dict, event: dict) -> Optional[dict]:
        """Match a single rule against an event."""
        detection = rule.get("detection", {})
        selection = detection.get("selection", {})
        condition = detection.get("condition", "selection")
        # Check logsource filter
        logsource = rule.get("logsource", {})
        if logsource.get("honeypot"):
            if event.get("honeypot") != logsource["honeypot"]:
                return None
        if logsource.get("category") == "correlation":
            # Correlation rules match against campaign data, not individual events
            return None

        # Check selection criteria
        if not self._matches_selection(event, selection):
            return None

        # Check threshold conditions
        src_ip = event.get("src_ip", "unknown")
        rule_id = rule.get("id", "unknown")

        # Frequency counting for threshold rules
        if "count" in condition:
            threshold = self._parse_threshold(condition)
            count_key = f"{rule_id}:{src_ip}"
            self._counters[count_key]["count"] += 1
            if self._counters[count_key]["count"] >= threshold:
                # Reset counter
                self._counters[count_key]["count"] = 0
                # Check dedup
                dedup_key = f"{rule_id}:{src_ip}:{event.get('event_type', '')}"
                if dedup_key in self._dedup:
                    return None
                self._dedup.add(dedup_key)
                return self._build_alert(rule, event)
            return None

        # Dedup check for non-threshold rules
        dedup_key = f"{rule_id}:{event.get('session_id', '')}"
        if dedup_key in self._dedup:
            return None
        self._dedup.add(dedup_key)

        return self._build_alert(rule, event)

    def _matches_selection(self, event: dict, selection: dict) -> bool:
        """Check if event matches all selection criteria."""
        for key, pattern in selection.items():
            event_value = self._get_nested(event, key)
            if event_value is None:
                return False
            if isinstance(pattern, list):
                # Match if event value matches ANY pattern in the list
                matched = False
                for p in pattern:
                    if isinstance(p, str) and p.startswith("*") and p.endswith("*"):
                        # Wildcard match
                        if p[1:-1] in str(event_value):
                            matched = True
                            break
                    elif isinstance(p, str) and p.startswith("*"):
                        if str(event_value).endswith(p[1:]):
                            matched = True
                            break
                    elif isinstance(p, str) and p.endswith("*"):
                        if str(event_value).startswith(p[:-1]):
                            matched = True
                            break
                    elif str(event_value) == p:
                        matched = True
                        break
                if not matched:
                    return False
            elif isinstance(pattern, str):
                if pattern.startswith(">="):
                    try:
                        if not (int(event_value) >= int(pattern[2:])):
                            return False
                    except (ValueError, TypeError):
                        return False
                else:
                    if str(event_value) != pattern:
                        return False
            elif isinstance(pattern, bool):
                if event_value != pattern:
                    return False
        return True

    def _get_nested(self, d: dict, key: str):
        """Get nested value using dot notation like 'extra.username_tried'."""
        parts = key.split(".")
        value = d
        for part in parts:
            if isinstance(value, dict):
                value = value.get(part)
            else:
                return None
        return value

    def _parse_threshold(self, condition: str) -> int:
        """Parse threshold from condition string like 'count(src_ip) > 5'."""
        import re

        m = re.search(r">\s*(\d+)", condition)
        if m:
            return int(m.group(1))
        return 1

    def _build_alert(self, rule: dict, event: dict) -> dict:
        """Build an alert dict from a triggered rule."""
        return {
            "alert_id": hashlib.sha256(
                f"{rule['id']}:{event.get('session_id', '')}:{datetime.now().isoformat()}".encode()
            ).hexdigest()[:16],
            "rule_id": rule.get("id", "unknown"),
            "rule_title": rule.get("title", "Untitled"),
            "level": rule.get("level", "medium"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": event.get("src_ip", "unknown"),
            "honeypot": event.get("honeypot", "unknown"),
            "event_type": event.get("event_type", "unknown"),
            "session_id": event.get("session_id", "unknown"),
            "tags": rule.get("tags", []),
            "response": rule.get("response", []),
        }
