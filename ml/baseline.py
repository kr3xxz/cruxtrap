"""Rule-based baseline classifier for comparison against ML model."""

from typing import Dict, Any


class BaselineClassifier:
    """Simple rule-based classifier using thresholds and heuristics.

    This serves as the comparison baseline for the ML model.
    The ML model must outperform this to be considered useful.
    """

    def __init__(self):
        self.brute_force_threshold = 5
        self.sql_keyword_threshold = 3
        self.dangerous_cmd_threshold = 2
        self.interval_threshold = 1.0
        self.honeypot_diversity_threshold = 2

    def predict(self, features: Dict[str, float]) -> Dict[str, Any]:
        attack_type = self._classify(features)
        confidence = self._calculate_confidence(features, attack_type)
        anomaly_score = self._calculate_anomaly_score(features)

        return {
            "attack_type": attack_type,
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "is_anomaly": anomaly_score > 0.5,
            "model_used": "baseline",
        }

    def _classify(self, features: Dict[str, float]) -> str:
        # SQL Injection
        sql_count = features.get("sql_keyword_count", 0)
        if sql_count >= self.sql_keyword_threshold:
            return "sql_injection"

        # Brute force
        conn_freq = features.get("connection_frequency", 0)
        if conn_freq >= self.brute_force_threshold:
            return "brute_force"

        # Directory traversal
        if features.get("path_has_double_dot", 0) > 0:
            return "directory_traversal"

        # Port scan / vulnerability scan
        has_multi_honeypot = features.get("multi_honeypot_attacker", 0) > 0
        high_event_rate = features.get("events_last_60s", 0) > 10
        if has_multi_honeypot and high_event_rate:
            return "port_scan"

        # Dangerous command
        if features.get("has_dangerous_command", 0) > 0:
            # Check if combined with high entropy for ransomware-like behavior
            if features.get("command_entropy", 0) > 4:
                return "ransomware_probe"
            return "data_exfiltration"

        # Credential stuffing (many usernames/passwords with different patterns)
        if (
            features.get("username_is_common", 0) > 0
            and features.get("password_length", 0) > 8
        ):
            return "credential_stuffing"

        # Botnet beacon (requires strong evidence: regular intervals + night + low diversity + many events)
        has_std = features.get("std_interval_seconds", -1)
        is_night = features.get("is_night", 0)
        event_count = features.get("events_last_60s", 0)
        if has_std >= 0 and has_std < 2 and is_night > 0 and event_count > 20:
            return "botnet_beacon"

        # Admin username targeting
        if features.get("username_is_admin", 0) > 0:
            return "brute_force"

        # Port-based heuristics
        if features.get("honeypot_http", 0) > 0 and features.get("path_depth", 0) > 2:
            return "vulnerability_scan"

        return "normal_traffic"

    def _calculate_confidence(self, features: Dict, attack_type: str) -> float:
        base_confidence = 0.5

        if attack_type == "sql_injection":
            sql_count = features.get("sql_keyword_count", 0)
            base_confidence = min(0.5 + sql_count * 0.1, 0.95)

        elif attack_type == "brute_force":
            freq = features.get("connection_frequency", 0)
            base_confidence = min(0.5 + freq * 0.05, 0.95)

        elif attack_type == "directory_traversal":
            base_confidence = 0.8

        elif attack_type == "ransomware_probe":
            base_confidence = 0.7

        elif attack_type == "botnet_beacon":
            base_confidence = 0.75

        return base_confidence

    def _calculate_anomaly_score(self, features: Dict) -> float:
        score = 0.0

        # Night activity
        if features.get("is_night", 0) > 0:
            score += 0.1

        # High connection frequency
        freq = features.get("connection_frequency", 0)
        if freq > 10:
            score += 0.3
        elif freq > 5:
            score += 0.2

        # SQL injection indicators
        if features.get("sql_keyword_count", 0) > 0:
            score += min(features["sql_keyword_count"] * 0.15, 0.6)

        # Path traversal
        if features.get("path_has_double_dot", 0) > 0:
            score += 0.4

        # Dangerous commands
        if features.get("has_dangerous_command", 0) > 0:
            score += 0.3

        # Multi-honeypot activity
        if features.get("multi_honeypot_attacker", 0) > 0:
            score += 0.2

        # Admin username
        if features.get("username_is_admin", 0) > 0:
            score += 0.15

        # High command entropy (potential obfuscation)
        if features.get("command_entropy", 0) > 4.5:
            score += 0.2

        # Weekend activity
        if features.get("is_weekend", 0) > 0 and features.get("is_night", 0) > 0:
            score += 0.1

        return min(score, 1.0)
