"""Tests for the correlation engine."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from correlation_engine.link import CorrelationGraph


def test_same_ip_correlation():
    g = CorrelationGraph()
    event_a = {
        "session_id": "sess1",
        "src_ip": "1.2.3.4",
        "timestamp": "2026-07-01T12:00:00",
        "honeypot": "ssh",
        "event_type": "brute_force",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    event_b = {
        "session_id": "sess2",
        "src_ip": "1.2.3.4",
        "timestamp": "2026-07-01T12:05:00",
        "honeypot": "web",
        "event_type": "probe",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    result = g.process_event(event_a)
    assert result is None  # first event, nothing to correlate
    result = g.process_event(event_b)
    assert result is not None
    assert "campaign_id" in result
    assert len(result["linked_sessions"]) >= 1


def test_subnet_correlation():
    g = CorrelationGraph()
    event_a = {
        "session_id": "sess1",
        "src_ip": "1.2.3.4",
        "timestamp": "2026-07-01T12:00:00",
        "honeypot": "ssh",
        "event_type": "brute_force",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    event_b = {
        "session_id": "sess2",
        "src_ip": "1.2.3.100",
        "timestamp": "2026-07-01T12:01:00",
        "honeypot": "web",
        "event_type": "probe",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    g.process_event(event_a)
    result = g.process_event(event_b)
    assert result is not None


def test_no_correlation_different_ips():
    g = CorrelationGraph()
    event_a = {
        "session_id": "sess1",
        "src_ip": "1.2.3.4",
        "timestamp": "2026-07-01T12:00:00",
        "honeypot": "ssh",
        "event_type": "brute_force",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    event_b = {
        "session_id": "sess2",
        "src_ip": "5.6.7.8",
        "timestamp": "2026-07-02T12:00:00",
        "honeypot": "redis",
        "event_type": "probe",
        "raw_payload": "",
        "extra": {},
        "geoip": {},
    }
    g.process_event(event_a)
    result = g.process_event(event_b)
    assert result is None


def test_campaign_stats():
    g = CorrelationGraph()
    g.process_event(
        {
            "session_id": "s1",
            "src_ip": "1.2.3.4",
            "timestamp": "2026-07-01T12:00:00",
            "honeypot": "ssh",
            "event_type": "brute_force",
            "raw_payload": "",
            "extra": {},
            "geoip": {},
        }
    )
    g.process_event(
        {
            "session_id": "s2",
            "src_ip": "1.2.3.4",
            "timestamp": "2026-07-01T12:05:00",
            "honeypot": "web",
            "event_type": "probe",
            "raw_payload": "",
            "extra": {},
            "geoip": {},
        }
    )
    stats = g.get_campaign_stats()
    assert len(stats) >= 1
    assert stats[0]["session_count"] >= 2
