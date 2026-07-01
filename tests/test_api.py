"""Tests for API routes."""
import pytest
from httpx import AsyncClient, ASGITransport
from api.main import app


@pytest.fixture
def client():
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test")


@pytest.mark.asyncio
async def test_health(client):
    async with client as ac:
        resp = await ac.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "version" in data


@pytest.mark.asyncio
async def test_dashboard_summary(client):
    async with client as ac:
        resp = await ac.get("/api/dashboard/summary")
    assert resp.status_code in (200, 503)


@pytest.mark.asyncio
async def test_attacks_list(client):
    async with client as ac:
        resp = await ac.get("/api/attacks")
    assert resp.status_code in (200, 503)


@pytest.mark.asyncio
async def test_honeypot_status(client):
    async with client as ac:
        resp = await ac.get("/api/dashboard/honeypots")
    assert resp.status_code in (200, 503)


@pytest.mark.asyncio
async def test_campaigns(client):
    async with client as ac:
        resp = await ac.get("/api/campaigns")
    assert resp.status_code in (200, 503)


@pytest.mark.asyncio
async def test_mitre_matrix(client):
    async with client as ac:
        resp = await ac.get("/api/mitre/matrix")
    assert resp.status_code == 200
    data = resp.json()
    assert "matrix" in data


@pytest.mark.asyncio
async def test_model_info(client):
    async with client as ac:
        resp = await ac.get("/api/ml/model-info")
    assert resp.status_code == 200
