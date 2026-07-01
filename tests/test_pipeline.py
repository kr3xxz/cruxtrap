"""Tests for pipeline components."""
import pytest
from datetime import datetime


class TestLogger:
    def test_validate_event(self):
        from pipeline.logger import validate_event
        assert validate_event({"timestamp": "now", "honeypot": "ssh", "event_type": "login", "src_ip": "1.2.3.4"})
        assert not validate_event({"timestamp": "now"})
        assert not validate_event({})


class TestCorrelator:
    def test_severity_scoring(self):
        from pipeline.correlator import AttackerCorrelator
        c = AttackerCorrelator()
        campaign = {
            "honeypots_touched": ["ssh", "http", "ftp"],
            "event_count": 50,
            "techniques_used": ["login_attempt", "sql_injection"],
        }
        score = c._calculate_severity(campaign)
        assert score > 0
        assert score <= 100

    def test_severity_labels(self):
        from pipeline.correlator import AttackerCorrelator
        c = AttackerCorrelator()
        assert c._score_to_severity(80) == "critical"
        assert c._score_to_severity(60) == "high"
        assert c._score_to_severity(30) == "medium"
        assert c._score_to_severity(15) == "low"
        assert c._score_to_severity(5) == "info"


class TestCanary:
    def test_generate_token(self):
        from pipeline.canary import generate_token, TOKEN_PREFIXES
        token = generate_token("aws_key")
        assert token.startswith(TOKEN_PREFIXES["aws_key"])
        assert len(token) > 20

    def test_canary_manager(self):
        from pipeline.canary import CanaryManager
        mgr = CanaryManager()
        tokens = mgr.initialize_tokens()
        assert len(tokens) > 0

        first_token = tokens[0]["token"]
        result = mgr.check_token(first_token)
        assert result is not None

        alert = mgr.trigger_token(first_token, "5.6.7.8")
        assert alert["is_canary_trigger"]
        assert alert["severity"] == "critical"


class TestMITRE:
    def test_event_mapping(self):
        from pipeline.mitre_mapper import map_event_to_mitre
        result = map_event_to_mitre("sql_injection", "http")
        assert result["mitre_technique_id"] == "T1190"
        assert result["mitre_tactic"] == "Initial Access"

        result = map_event_to_mitre("unknown_event")
        assert result["mitre_technique_id"] == ""

    def test_matrix(self):
        from pipeline.mitre_mapper import get_mitre_matrix
        matrix = get_mitre_matrix()
        assert len(matrix) > 0
        assert "Initial Access" in matrix
        assert "Credential Access" in matrix


class TestAlerting:
    def test_dedup_key(self):
        from pipeline.alerting import AlertDispatcher
        d = AlertDispatcher()
        key = d._dedup_key({"src_ip": "1.2.3.4", "event_type": "brute_force", "data": {}})
        assert "1.2.3.4" in key

        key2 = d._dedup_key({"src_ip": "1.2.3.4", "event_type": "sql_injection", "data": {"event_type": "sql_attempt"}})
        assert "sql_attempt" in key2
