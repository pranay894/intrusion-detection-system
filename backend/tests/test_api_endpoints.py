import pytest
import httpx

import app.db.database as database
from app.main import app


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Use a temporary database for API tests."""
    test_db_path = tmp_path / "test_api_incidents.db"
    monkeypatch.setattr(database, "DB_PATH", test_db_path)
    database.create_incidents_table()
    yield test_db_path


@pytest.mark.anyio
async def test_health_endpoint(test_db):
    """Verify /health endpoint returns healthy."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "service" in data


@pytest.mark.anyio
async def test_list_incidents_empty(test_db):
    """Verify listing standard incidents from empty database."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/api/incidents/")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 0
        assert data["incidents"] == []


@pytest.mark.anyio
async def test_dashboard_summary(test_db):
    """Verify /api/dashboard/summary calculates correct KPI numbers."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/api/dashboard/summary")
        assert response.status_code == 200
        data = response.json()
        assert "total_incidents" in data
        assert "total_distributed_incidents" in data
        assert "total_all_incidents" in data


@pytest.mark.anyio
async def test_response_expiration_endpoint(test_db):
    """Verify /api/incidents/responses/expire works cleanly."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.post("/api/incidents/responses/expire")
        assert response.status_code == 200
        data = response.json()
        assert "expired_actions" in data


@pytest.mark.anyio
async def test_manual_response_standard_incident(test_db):
    """Verify manual response execution on a HIGH severity standard incident."""
    inc_id = database.insert_incident(
        src_ip="198.51.100.95",
        username="admin",
        failed_attempts=12,
        first_seen="2026-11-20T10:00:00+00:00",
        last_seen="2026-11-20T10:02:00+00:00",
        severity="HIGH",
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.post(f"/api/incidents/{inc_id}/simulate-response")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ACTIVE"
        assert data["response_id"] is not None

        # Check response history
        res = await client.get("/api/incidents/responses")
        assert res.status_code == 200
        actions = res.json()["response_actions"]
        assert len(actions) == 1
        assert actions[0]["status"] == "ACTIVE"
