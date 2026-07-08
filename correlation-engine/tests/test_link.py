"""Tests for the correlation engine."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import pytest
from correlation_engine.link import CorrelationGraph


@pytest.mark.asyncio
async def test_same_ip_correlation():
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
    result = await g.process_event(event_a)
    assert result is None
    result = await g.process_event(event_b)
    assert result is not None
    assert "campaign_id" in result
    assert len(result["linked_sessions"]) >= 1


@pytest.mark.asyncio
async def test_subnet_correlation():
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
    await g.process_event(event_a)
    result = await g.process_event(event_b)
    assert result is not None


@pytest.mark.asyncio
async def test_no_correlation_different_ips():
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
    await g.process_event(event_a)
    result = await g.process_event(event_b)
    assert result is None


@pytest.mark.asyncio
async def test_campaign_stats():
    g = CorrelationGraph()
    await g.process_event(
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
    await g.process_event(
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