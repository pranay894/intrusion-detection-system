
import sqlite3

import pytest

import app.db.database as database
from app.services.detection_service import evaluate_failed_logins


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Give each test its own temporary SQLite database."""
    test_db_path = tmp_path / "test_incidents.db"

    monkeypatch.setattr(database, "DB_PATH", test_db_path)

    database.create_incidents_table()

    yield test_db_path


def test_failed_logins_below_threshold(test_db):
    result = evaluate_failed_logins(
        src_ip="192.0.2.20",
        username="test_user",
        failed_attempts=3,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:02:00+00:00",
    )

    assert result["detected"] is False
    assert result["reason"] == "Failed login threshold not reached"

    incidents = database.get_recent_incidents()
    assert len(incidents) == 0


def test_failed_logins_reach_threshold(test_db):
    result = evaluate_failed_logins(
        src_ip="192.0.2.21",
        username="admin",
        failed_attempts=5,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:03:00+00:00",
    )

    assert result["detected"] is True
    assert result["src_ip"] == "192.0.2.21"
    assert result["username"] == "admin"
    assert result["failed_attempts"] == 5
    assert result["severity"] == "MEDIUM"
    assert result["incident_id"] is not None

    incidents = database.get_recent_incidents()
    assert len(incidents) == 1
    assert incidents[0]["src_ip"] == "192.0.2.21"


def test_failed_logins_outside_time_window(test_db):
    result = evaluate_failed_logins(
        src_ip="192.0.2.22",
        username="root",
        failed_attempts=5,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:10:00+00:00",
    )

    assert result["detected"] is False
    assert result["reason"] == (
        "Failed attempts occurred outside the detection window"
    )

    incidents = database.get_recent_incidents()
    assert len(incidents) == 0


def test_high_response_only_on_first_escalation(test_db, monkeypatch):
    """A repeated HIGH incident must not request another block."""
    import app.services.detection_service as detection_service

    response_calls = []

    def fake_block(ip):
        response_calls.append(ip)
        return {"success": True, "mocked": True}

    monkeypatch.setattr(detection_service, "request_ip_block", fake_block)
    monkeypatch.setattr(detection_service, "AUTO_RESPONSE_ENABLED", True)
    monkeypatch.setattr(
        detection_service, "create_simulated_response_action", lambda **kwargs: 999
    )



    event = {
        "src_ip": "192.0.2.80",
        "username": "admin",
        "first_seen": "2026-10-18T10:00:00+00:00",
        "last_seen": "2026-10-18T10:02:00+00:00",
    }



    # Initial MEDIUM incident does not block.
    first = evaluate_failed_logins(**event, failed_attempts=5)
    assert first["severity"] == "MEDIUM"
    assert len(response_calls) == 0



    # Escalation to HIGH requests a block exactly once.
    escalated = evaluate_failed_logins(**event, failed_attempts=10)
    assert escalated["severity"] == "HIGH"
    assert len(response_calls) == 1



    # Repeated scan of the same HIGH incident must not request another block.
    repeated = evaluate_failed_logins(**event, failed_attempts=12)
    assert repeated["severity"] == "HIGH"
    assert repeated["duplicate"] is True
    assert len(response_calls) == 1


def test_canary_account_zero_tolerance_instant_high(test_db):
    """Canary / honey-user attacks must trigger instant HIGH severity on attempt 1."""
    import app.services.detection_service as detection_service

    result = detection_service.evaluate_failed_logins(
        src_ip="192.0.2.99",
        username="root",
        failed_attempts=1,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:00:05+00:00",
    )

    assert result["detected"] is True
    assert result["severity"] == "HIGH"
    assert result["is_canary"] is True
    assert "Canary" in result["reason"]


def test_progressive_recidivism_strike_calculation(test_db):
    """Verify progressive strike escalation: Strike 1 (5m), Strike 2 (15m), Strike 3 (60m)."""
    import app.services.detection_service as detection_service

    # No prior offenses -> Strike 1 (5 min)
    s1, d1 = detection_service.calculate_strike_tier("192.0.2.150")
    assert s1 == 1
    assert d1 == 5

    # Insert a prior response action in test_db
    inc1 = database.insert_incident(
        src_ip="192.0.2.150",
        username="testuser",
        failed_attempts=10,
        first_seen="2026-10-18T10:00:00+00:00",
        last_seen="2026-10-18T10:02:00+00:00",
        severity="HIGH",
    )
    database.create_simulated_response_action("STANDARD", inc1, "testuser", duration_minutes=5)

    # 1 prior offense -> Strike 2 (15 min)
    s2, d2 = detection_service.calculate_strike_tier("192.0.2.150")
    assert s2 == 2
    assert d2 == 15

    # Insert a second incident for the same IP (new offense)
    inc2 = database.insert_incident(
        src_ip="192.0.2.150",
        username="testuser",
        failed_attempts=10,
        first_seen="2026-10-18T10:10:00+00:00",
        last_seen="2026-10-18T10:12:00+00:00",
        severity="HIGH",
    )
    database.create_simulated_response_action("STANDARD", inc2, "testuser", duration_minutes=15)

    # 2 prior offenses -> Strike 3 (60 min)
    s3, d3 = detection_service.calculate_strike_tier("192.0.2.150")
    assert s3 == 3
    assert d3 == 60


def test_strike_window_ignores_offenses_older_than_one_hour(test_db):
    """Offenses older than 1 hour must not escalate the strike tier."""
    from datetime import datetime, timedelta, timezone
    import app.services.detection_service as detection_service

    inc_old = database.insert_incident(
        src_ip="192.0.2.151",
        username="testuser",
        failed_attempts=10,
        first_seen="2026-10-18T08:00:00+00:00",
        last_seen="2026-10-18T08:02:00+00:00",
        severity="HIGH",
    )
    old_time = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    conn = database.get_db_connection()
    conn.execute(
        """
        INSERT INTO response_actions (
            incident_type, incident_id, username, action, status, created_at, expires_at, details
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("STANDARD", inc_old, "testuser", "SIMULATED_ACCOUNT_PROTECTION", "EXPIRED", old_time, old_time, "{}"),
    )
    conn.commit()
    conn.close()

    # Old offense (> 1 hour ago) should be ignored -> still Strike 1 (5 min)
    strike, duration = detection_service.calculate_strike_tier("192.0.2.151")
    assert strike == 1
    assert duration == 5


def test_agent_accepts_strike_durations():
    """Agent ResponseRequest must accept 5, 15, and 60 minute strike durations."""
    from agent.agent import ResponseRequest

    for minutes in (5, 15, 60):
        req = ResponseRequest(ip="192.0.2.152", duration_minutes=minutes)
        assert req.duration_minutes == minutes
