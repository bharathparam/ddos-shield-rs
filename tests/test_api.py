import asyncio
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from main import app
from db.session import init_db

@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    await init_db()

@pytest.mark.asyncio
async def test_health_check_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "services" in data

@pytest.mark.asyncio
async def test_analyze_traffic_endpoint():
    payload = {
        "source_ip": "192.168.1.105",
        "packets_per_sec": 45000.0,
        "bytes_per_packet": 64.0,
        "syn_count": 12000.0,
        "syn_ratio": 0.3,
        "window_size": "5s"
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/v1/analyze/traffic", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "is_attack" in data
    assert "attack_type" in data
    assert "confidence" in data
    assert "action" in data

@pytest.mark.asyncio
async def test_get_stats_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/v1/stats")
    assert response.status_code == 200
    data = response.json()
    assert "requests_per_sec" in data
    assert "attacks_blocked" in data
    assert "model_accuracy" in data

@pytest.mark.asyncio
async def test_blacklist_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # GET blacklist
        res_get = await ac.get("/api/v1/blacklist")
        assert res_get.status_code == 200

        # POST add to blacklist with admin auth header
        headers = {"Authorization": "Bearer demo-token"}
        res_add = await ac.post("/api/v1/blacklist/192.168.1.99", json={"duration_seconds": 3600}, headers=headers)
        assert res_add.status_code == 200
        assert res_add.json()["success"] is True

        # DELETE remove from blacklist
        res_del = await ac.delete("/api/v1/blacklist/192.168.1.99", headers=headers)
        assert res_del.status_code == 200
        assert res_del.json()["success"] is True

@pytest.mark.asyncio
async def test_mitigation_trigger_endpoint():
    headers = {"Authorization": "Bearer demo-token"}
    payload = {
        "target_ip": "203.0.113.88",
        "action": "BLACKHOLE",
        "duration_seconds": 3600,
        "reason": "Test Emergency Trigger"
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/v1/mitigation/trigger", json=payload, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["details"]["target_ip"] == "203.0.113.88"

@pytest.mark.asyncio
async def test_model_retrain_endpoint():
    headers = {"Authorization": "Bearer demo-token"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/v1/model/retrain", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "QUEUED"
