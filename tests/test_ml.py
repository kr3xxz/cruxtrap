"""Tests for ML components."""
import pytest
import numpy as np


class TestFeatures:
    def test_extract_features(self):
        from ml.features import extract_features
        event = {
            "timestamp": "2024-01-15T12:00:00",
            "honeypot": "ssh",
            "event_type": "login_attempt",
            "src_ip": "1.2.3.4",
            "src_port": 22,
            "data": {
                "username": "admin",
                "password": "password123",
            },
            "raw": "Login attempt: admin:password123",
        }
        features = extract_features(event)
        assert features["hour_of_day"] == 12
        assert features["username_is_admin"] == 1.0
        assert features["honeypot_ssh"] == 1.0
        assert features["event_type_login_attempt"] == 1.0

    def test_extract_features_sql_injection(self):
        from ml.features import extract_features
        event = {
            "timestamp": "2024-01-15T03:00:00",
            "honeypot": "http",
            "event_type": "sql_injection_attempt",
            "src_ip": "5.6.7.8",
            "data": {
                "username": "' OR '1'='1",
                "path": "/login",
                "query_params": {"q": "' OR '1'='1"},
            },
            "raw": "SQLi attempt on /login",
        }
        features = extract_features(event)
        assert features["is_night"] == 1.0
        assert features["sql_keyword_count"] > 0

    def test_extract_features_normal(self):
        from ml.features import extract_features
        event = {
            "timestamp": "2024-01-15T14:30:00",
            "honeypot": "ssh",
            "event_type": "command",
            "src_ip": "10.0.0.1",
            "data": {
                "command": "ls -la",
                "username": "john",
            },
            "raw": "Command: ls -la",
        }
        features = extract_features(event)
        assert features["hour_of_day"] == 14
        assert features["is_weekend"] == 0.0  # Monday
        assert features["has_dangerous_command"] == 0.0


class TestBaseline:
    def test_baseline_classifier(self):
        from ml.baseline import BaselineClassifier
        clf = BaselineClassifier()

        features_sqli = {"sql_keyword_count": 5}
        result = clf.predict(features_sqli)
        assert result["attack_type"] == "sql_injection"
        assert result["is_anomaly"]

        features_normal = {"sql_keyword_count": 0, "connection_frequency": 0}
        result = clf.predict(features_normal)
        assert result["attack_type"] == "normal_traffic"


class TestDataset:
    def test_generate_dataset(self):
        from ml.dataset import generate_dataset
        events = generate_dataset(100)
        assert len(events) == 100
        for event in events:
            assert "attack_type" in event
            assert "honeypot" in event
            assert "src_ip" in event
            assert "timestamp" in event

    def test_generate_dataset_with_features(self):
        from ml.dataset import generate_dataset_with_features
        df = generate_dataset_with_features(50)
        assert len(df) == 50
        assert "attack_type" in df.columns
        assert "hour_of_day" in df.columns
