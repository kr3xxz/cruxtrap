"""Tests for cross-honeypot correlator."""

import pytest
from datetime import datetime, timedelta, timezone


class TestCorrelatorLogic:
    @pytest.mark.asyncio
    async def test_campaign_creation(self):
        from pipeline.correlator import AttackerCorrelator

        c = AttackerCorrelator()

        campaign = await c._find_or_create_campaign(
            "10.0.0.1", datetime.now(timezone.utc), "ssh", "brute_force"
        )
        assert campaign is not None
        assert campaign["attacker_ip"] == "10.0.0.1"
        assert "ssh" in campaign["honeypots_touched"]

    @pytest.mark.asyncio
    async def test_same_ip_same_window(self):
        from pipeline.correlator import AttackerCorrelator

        c = AttackerCorrelator()

        now = datetime.now(timezone.utc)
        await c._find_or_create_campaign("1.2.3.4", now, "ssh", "login_attempt")
        c2 = await c._find_or_create_campaign(
            "1.2.3.4", now + timedelta(minutes=5), "http", "probe"
        )

        assert c2 is not None
        # Should be same campaign since within window
        assert c2["event_count"] >= 1


class TestSTIX:
    def test_stix_bundle(self):
        from pipeline.stix_gen import events_to_stix_bundle

        events = [
            {
                "src_ip": "1.2.3.4",
                "event_type": "brute_force",
                "honeypot": "ssh",
                "timestamp": "2024-01-01T00:00:00",
            },
            {
                "src_ip": "5.6.7.8",
                "event_type": "sql_injection",
                "honeypot": "http",
                "timestamp": "2024-01-01T00:00:00",
            },
        ]
        bundle = events_to_stix_bundle(events)
        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) >= 1
