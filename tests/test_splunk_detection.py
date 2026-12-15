
import pytest

import app.db.database as database
from app.services.detection_service import evaluate_failed_logins


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Use a separate temporary database for each test."""

    test_db_path = tmp_path / "test_incidents.db"

    monkeypatch.setattr(database, "DB_PATH", test_db_path)
    database.create_incidents_table()

    yield test_db_path


def test_threshold_detection(test_db):
    """Five failed attempts within five minutes should trigger detection."""

    result = evaluate_failed_logins(
        src_ip="192.0.2.50",
        username="test_admin",
        failed_attempts=5,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:02:00+00:00",
    )

    assert result["detected"] is True
    assert result["failed_attempts"] == 5
    assert result["severity"] == "MEDIUM"
    assert result["incident_id"] is not None
    assert result["duplicate"] is False

    incidents = database.get_recent_incidents()

    assert len(incidents) == 1
    assert incidents[0]["src_ip"] == "192.0.2.50"


def test_duplicate_incident_not_created(test_db):
    """Evaluating the same attack twice should reuse its incident."""

    event = {
        "src_ip": "192.0.2.60",
        "username": "admin",
        "failed_attempts": 5,
        "first_seen": "2026-10-18T10:00:00+00:00",
        "last_seen": "2026-10-18T10:02:00+00:00",
    }

    first_result = evaluate_failed_logins(**event)
    second_result = evaluate_failed_logins(**event)

    assert first_result["detected"] is True
    assert first_result["duplicate"] is False

    assert second_result["detected"] is True
    assert second_result["duplicate"] is True

    assert first_result["incident_id"] == second_result["incident_id"]

    incidents = database.get_recent_incidents()
    assert len(incidents) == 1


if __name__ == "__main__":
    print("Run this test file using pytest.")
