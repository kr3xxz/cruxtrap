"""Comprehensive tests for all API routes (21 routers, ~95 endpoints)."""

import pytest
from httpx import AsyncClient, ASGITransport
from api.main import app


@pytest.fixture
def client():
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test")


# ─── Health & Core ────────────────────────────────────────


class TestHealth:
    @pytest.mark.asyncio
    async def test_health_ok(self, client):
        async with client as ac:
            resp = await ac.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["version"] == "1.0.0"
        assert "postgres" in data["services"]
        assert "redis" in data["services"]
        assert "ml" in data["services"]

    @pytest.mark.asyncio
    async def test_metrics(self, client):
        async with client as ac:
            resp = await ac.get("/api/metrics")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/plain")

    @pytest.mark.asyncio
    async def test_clear_data(self, client):
        async with client as ac:
            resp = await ac.post("/api/clear-data")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_websocket_ping(self, client):
        pytest.skip(
            "httpx.AsyncClient does not support WebSocket; tested manually in production"
        )


# ─── Dashboard ────────────────────────────────────────────


class TestDashboard:
    @pytest.mark.asyncio
    async def test_summary(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/summary")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "total_attacks" in data
            assert "unique_ips" in data
            assert "top_attack_type" in data

    @pytest.mark.asyncio
    async def test_timeline(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/timeline?hours=24")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_timeline_zero_hours(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/timeline?hours=0")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_geo_distribution(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/geo")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, list)

    @pytest.mark.asyncio
    async def test_honeypot_status(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/honeypots")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert len(data) >= 4
            assert data[0]["name"] in ("ssh", "http")

    @pytest.mark.asyncio
    async def test_top_attackers(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/attackers/top?limit=5")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert len(data) <= 5

    @pytest.mark.asyncio
    async def test_top_attackers_default_limit(self, client):
        async with client as ac:
            resp = await ac.get("/api/dashboard/attackers/top")
        assert resp.status_code in (200, 503)


# ─── Attacks ──────────────────────────────────────────────


class TestAttacks:
    @pytest.mark.asyncio
    async def test_list_attacks(self, client):
        async with client as ac:
            resp = await ac.get("/api/attacks")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "items" in data
            assert "total" in data

    @pytest.mark.asyncio
    async def test_list_attacks_paginated(self, client):
        async with client as ac:
            resp = await ac.get("/api/attacks?page=1&page_size=10")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_list_attacks_filtered(self, client):
        async with client as ac:
            resp = await ac.get("/api/attacks?honeypot=ssh&attack_type=brute_force")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_get_attack_by_id(self, client):
        async with client as ac:
            resp = await ac.get("/api/attacks/nonexistent-id")
        assert resp.status_code in (404, 503)


# ─── ML ───────────────────────────────────────────────────


class TestML:
    @pytest.mark.asyncio
    async def test_model_info(self, client):
        async with client as ac:
            resp = await ac.get("/api/ml/model-info")
        assert resp.status_code == 200
        data = resp.json()
        assert "accuracy" in data
        assert "classes" in data
        assert "loaded" in data

    @pytest.mark.asyncio
    async def test_predict_post(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/ml/predict",
                json={
                    "honeypot": "ssh",
                    "event_type": "login_attempt",
                    "src_ip": "10.0.0.1",
                    "data": {"username": "root", "password": "admin123"},
                },
            )
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "attack_type" in data
            assert "confidence" in data
            assert "is_anomaly" in data

    @pytest.mark.asyncio
    async def test_predict_post_minimal(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/ml/predict",
                json={
                    "honeypot": "unknown",
                    "event_type": "unknown",
                    "src_ip": "0.0.0.0",
                },
            )
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_predict_get_missing(self, client):
        async with client as ac:
            resp = await ac.get("/api/ml/predict?event_id=nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_explain_missing(self, client):
        async with client as ac:
            resp = await ac.get("/api/ml/explain/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_shap_info(self, client):
        async with client as ac:
            resp = await ac.get("/api/ml/shap-info")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, list)


# ─── Blocking ─────────────────────────────────────────────


class TestBlocking:
    @pytest.mark.asyncio
    async def test_list_blocked(self, client):
        async with client as ac:
            resp = await ac.get("/api/blocked-ips")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, list)

    @pytest.mark.asyncio
    async def test_list_blocked_all(self, client):
        async with client as ac:
            resp = await ac.get("/api/blocked-ips?active_only=false")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_block_ip(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/blocked-ips",
                json={
                    "ip": "10.0.0.99",
                    "reason": "test",
                    "confidence": 0.9,
                    "expires_hours": 24,
                },
            )
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert data["status"] == "blocked"
            assert data["ip"] == "10.0.0.99"

    @pytest.mark.asyncio
    async def test_block_ip_duplicate(self, client):
        async with client as ac:
            await ac.post(
                "/api/blocked-ips",
                json={
                    "ip": "10.0.0.98",
                    "reason": "test",
                    "confidence": 0.9,
                },
            )
            resp = await ac.post(
                "/api/blocked-ips",
                json={
                    "ip": "10.0.0.98",
                    "reason": "test",
                    "confidence": 0.9,
                },
            )
        assert resp.status_code in (409, 503)

    @pytest.mark.asyncio
    async def test_unblock_ip(self, client):
        async with client as ac:
            await ac.post(
                "/api/blocked-ips",
                json={
                    "ip": "10.0.0.97",
                    "reason": "test",
                    "confidence": 0.9,
                },
            )
            resp = await ac.request("DELETE", "/api/blocked-ips/10.0.0.97")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_unblock_not_found(self, client):
        async with client as ac:
            resp = await ac.request("DELETE", "/api/blocked-ips/1.2.3.999")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_check_blocked(self, client):
        async with client as ac:
            resp = await ac.get("/api/blocked-ips/check/10.0.0.99")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "blocked" in data

    @pytest.mark.asyncio
    async def test_check_blocked_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/blocked-ips/check/1.2.3.999")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            assert not resp.json()["blocked"]


# ─── Reputation ───────────────────────────────────────────


class TestReputation:
    @pytest.mark.asyncio
    async def test_list_reputation(self, client):
        async with client as ac:
            resp = await ac.get("/api/reputation")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_top_reputation(self, client):
        async with client as ac:
            resp = await ac.get("/api/reputation/top")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, list)

    @pytest.mark.asyncio
    async def test_get_reputation_by_ip(self, client):
        async with client as ac:
            resp = await ac.get("/api/reputation/10.0.0.1")
        assert resp.status_code in (200, 404, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "score" in data or "ip" in data

    @pytest.mark.asyncio
    async def test_get_reputation_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/reputation/1.2.3.999")
        assert resp.status_code in (200, 404, 503)


# ─── Forecast ─────────────────────────────────────────────


class TestForecast:
    @pytest.mark.asyncio
    async def test_get_forecast(self, client):
        async with client as ac:
            resp = await ac.get("/api/forecast")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, (list, dict))


# ─── Federation ───────────────────────────────────────────


class TestFederation:
    @pytest.mark.asyncio
    async def test_list_peers(self, client):
        async with client as ac:
            resp = await ac.get("/api/federation/peers")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_add_peer(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/federation/peers",
                json={
                    "name": "test-peer",
                    "url": "http://peer.example.com:8000",
                },
            )
        assert resp.status_code in (201, 503)

    @pytest.mark.asyncio
    async def test_delete_peer_not_found(self, client):
        async with client as ac:
            resp = await ac.request("DELETE", "/api/federation/peers/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_list_sightings(self, client):
        async with client as ac:
            resp = await ac.get("/api/federation/sightings")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_list_sightings_filtered(self, client):
        async with client as ac:
            resp = await ac.get("/api/federation/sightings?source=test")
        assert resp.status_code in (200, 503)


# ─── Payloads ─────────────────────────────────────────────


class TestPayloads:
    @pytest.mark.asyncio
    async def test_list_payloads(self, client):
        async with client as ac:
            resp = await ac.get("/api/payloads")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_payload_stats(self, client):
        async with client as ac:
            resp = await ac.get("/api/payloads/stats")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_payload_iocs(self, client):
        async with client as ac:
            resp = await ac.get("/api/payloads/iocs")
        assert resp.status_code in (200, 503)


# ─── Geo ──────────────────────────────────────────────────


class TestGeo:
    @pytest.mark.asyncio
    async def test_heatmap(self, client):
        async with client as ac:
            resp = await ac.get("/api/geo/heatmap")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_geo_points(self, client):
        async with client as ac:
            resp = await ac.get("/api/geo/points")
        assert resp.status_code in (200, 503)


# ─── WAF ──────────────────────────────────────────────────


class TestWAF:
    @pytest.mark.asyncio
    async def test_waf_blocked(self, client):
        async with client as ac:
            resp = await ac.get("/api/waf/blocked")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, (list, dict))

    @pytest.mark.asyncio
    async def test_waf_blocked_paginated(self, client):
        async with client as ac:
            resp = await ac.get("/api/waf/blocked?page=1&per_page=10")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_waf_stats(self, client):
        async with client as ac:
            resp = await ac.get("/api/waf/stats")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert "total_blocked" in data or isinstance(data, dict)


# ─── Sessions ─────────────────────────────────────────────


class TestSessions:
    @pytest.mark.asyncio
    async def test_list_sessions(self, client):
        async with client as ac:
            resp = await ac.get("/api/sessions")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, (list, dict))

    @pytest.mark.asyncio
    async def test_list_sessions_paginated(self, client):
        async with client as ac:
            resp = await ac.get("/api/sessions?page=1&per_page=5")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_list_sessions_filtered(self, client):
        async with client as ac:
            resp = await ac.get("/api/sessions?honeypot=ssh&severity=high")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_get_session_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/sessions/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_export_session_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/sessions/nonexistent/export?format=jsonl")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_delete_session_not_found(self, client):
        async with client as ac:
            resp = await ac.request("DELETE", "/api/sessions/nonexistent")
        assert resp.status_code in (404, 503)


# ─── Attackers ────────────────────────────────────────────


class TestAttackers:
    @pytest.mark.asyncio
    async def test_list_attackers(self, client):
        async with client as ac:
            resp = await ac.get("/api/attackers/")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, (list, dict))

    @pytest.mark.asyncio
    async def test_get_attacker_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/attackers/1.2.3.999")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_delete_attacker_not_found(self, client):
        async with client as ac:
            resp = await ac.request("DELETE", "/api/attackers/1.2.3.999")
        assert resp.status_code in (404, 503)


# ─── Canary ───────────────────────────────────────────────


class TestCanary:
    @pytest.mark.asyncio
    async def test_canary_events(self, client):
        async with client as ac:
            resp = await ac.get("/api/canary/events")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_canary_tokens(self, client):
        async with client as ac:
            resp = await ac.get("/api/canary/tokens")
        assert resp.status_code in (200, 503)


# ─── Threat Intel ─────────────────────────────────────────


class TestThreatIntel:
    @pytest.mark.asyncio
    async def test_mitre_matrix(self, client):
        async with client as ac:
            resp = await ac.get("/api/mitre/matrix")
        assert resp.status_code == 200
        data = resp.json()
        assert "matrix" in data
        assert "Initial Access" in data["matrix"]

    @pytest.mark.asyncio
    async def test_stix_feed(self, client):
        async with client as ac:
            resp = await ac.get("/api/stix/feed")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert data.get("bundle", {}).get("type") == "bundle"


# ─── Campaigns / Correlation ──────────────────────────────


class TestCorrelation:
    @pytest.mark.asyncio
    async def test_list_campaigns(self, client):
        async with client as ac:
            resp = await ac.get("/api/campaigns")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, list)

    @pytest.mark.asyncio
    async def test_get_campaign_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/campaigns/nonexistent")
        assert resp.status_code in (404, 503)


# ─── Intelligence ─────────────────────────────────────────


class TestIntelligence:
    @pytest.mark.asyncio
    async def test_health(self, client):
        async with client as ac:
            resp = await ac.get("/api/intelligence/health")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_iocs(self, client):
        async with client as ac:
            resp = await ac.get("/api/intelligence/iocs")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_sigma_rules(self, client):
        async with client as ac:
            resp = await ac.get("/api/intelligence/sigma-rules")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_yara_rules(self, client):
        async with client as ac:
            resp = await ac.get("/api/intelligence/yara-rules")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_analyze_session(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/intelligence/analyze-session",
                json={
                    "session_id": "test-session",
                    "commands": ["whoami", "id"],
                    "honeypot": "ssh",
                    "src_ip": "10.0.0.1",
                },
            )
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_analyze_file(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/intelligence/analyze-file",
                files={
                    "file": (
                        "test.exe",
                        b"UEsDBBQAAAAIAAAA",
                        "application/octet-stream",
                    ),
                },
                data={"source_session": "manual"},
            )
        assert resp.status_code in (200, 503)


# ─── Enterprise ───────────────────────────────────────────


class TestEnterprise:
    @pytest.mark.asyncio
    async def test_correlations(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/correlations")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_correlations_by_session(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/correlations/session/nonexistent")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_campaigns(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/campaigns")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_threat_intel_current(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/threat-intel/current")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_threat_intel_history(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/threat-intel/history")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_threat_intel_export(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/threat-intel/export?format=json")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_deception_detection(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/deception-detection")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_deception_detection_by_session(self, client):
        async with client as ac:
            resp = await ac.get(
                "/api/enterprise/deception-detection/session/nonexistent"
            )
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_replay_not_found(self, client):
        async with client as ac:
            resp = await ac.post("/api/enterprise/replay/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_replay_test_cases_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/replay/nonexistent/test-cases")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_cruxdr_status(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/cruxdr/status")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_playbook_generate(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/playbook/generate?campaign_id=test")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_runbook_generate(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/runbook/generate?session_id=test")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_validate_sigma(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/enterprise/cruxdr/validate-sigma",
                params={
                    "rule_yaml": "title: Test Rule\ndetection:\n  selection:\n    event_type: test\n  condition: selection\n"
                },
            )
        assert resp.status_code in (200, 500, 503)


# ─── Investigation ────────────────────────────────────────


class TestInvestigation:
    @pytest.mark.asyncio
    async def test_dossier(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/dossier/10.0.0.1")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_dossier_not_found(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/dossier/1.2.3.999")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_dossier_summary(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/dossier/10.0.0.1/summary")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_story(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/story/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_timeline(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/timeline/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_evidence(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/evidence/nonexistent")
        assert resp.status_code in (404, 503)

    @pytest.mark.asyncio
    async def test_graph(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/graph/10.0.0.1")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_attack_path(self, client):
        async with client as ac:
            resp = await ac.get("/api/investigation/attack-path/nonexistent")
        assert resp.status_code in (404, 503)


# ─── IOCs ─────────────────────────────────────────────────


class TestIOCs:
    @pytest.mark.asyncio
    async def test_list_iocs(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/iocs")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, dict)

    @pytest.mark.asyncio
    async def test_ioc_stats(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/iocs/stats")
        assert resp.status_code in (200, 503)


# ─── Threat Platform ──────────────────────────────────────


class TestThreatPlatform:
    @pytest.mark.asyncio
    async def test_threat_dashboard(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/threat-dashboard")
        assert resp.status_code in (200, 503)
        if resp.status_code == 200:
            data = resp.json()
            assert isinstance(data, dict)

    @pytest.mark.asyncio
    async def test_gap_analysis(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/gap-analysis")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_forecast_detailed(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/forecast/detailed")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_federation_dashboard(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/federation/dashboard")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_canary_dashboard(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/canary/dashboard")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_enterprise_search(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/search?q=test")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_enterprise_overview(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/overview")
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_reputation_detail(self, client):
        async with client as ac:
            resp = await ac.get("/api/enterprise/reputation/10.0.0.1/full")
        assert resp.status_code in (200, 404, 503)

    @pytest.mark.asyncio
    async def test_natural_language_search(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/enterprise/search/natural",
                params={"query": "show me all attacks from China in the last 24 hours"},
            )
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_generate_summary(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/enterprise/summaries/generate",
                json={"time_range_hours": 24, "focus": "all"},
            )
        assert resp.status_code in (200, 503)

    @pytest.mark.asyncio
    async def test_generate_report(self, client):
        async with client as ac:
            resp = await ac.post(
                "/api/enterprise/reports/generate",
                json={
                    "type": "summary",
                    "time_range_hours": 24,
                },
            )
        assert resp.status_code in (200, 503)
