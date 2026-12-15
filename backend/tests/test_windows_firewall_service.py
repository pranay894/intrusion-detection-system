import pytest
from unittest.mock import patch, MagicMock

import app.db.database as database
from app.services.windows_firewall_service import (
    validate_and_check_ip,
    get_rule_name,
    block_attacker_ip,
    unblock_expired_ips,
    get_all_protected_ips,
)


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    """Use a temporary database for testing."""
    test_db_path = tmp_path / "test_firewall_incidents.db"
    monkeypatch.setattr(database, "DB_PATH", test_db_path)
    database.create_incidents_table()
    yield test_db_path


def test_ip_validation_and_protection():
    """Verify that loopback, multicast, broadcast, and invalid IPs are protected."""
    # Loopback
    safe, reason, _ = validate_and_check_ip("127.0.0.1")
    assert not safe
    assert "Loopback" in reason

    safe, reason, _ = validate_and_check_ip("::1")
    assert not safe
    assert "Loopback" in reason

    # Multicast
    safe, reason, _ = validate_and_check_ip("224.0.0.1")
    assert not safe
    assert "Multicast" in reason

    # Broadcast
    safe, reason, _ = validate_and_check_ip("255.255.255.255")
    assert not safe
    assert "cannot be blocked" in reason

    # Invalid
    safe, reason, _ = validate_and_check_ip("not-an-ip")
    assert not safe
    assert "Invalid IP" in reason

    # Valid attacker IP
    safe, reason, _ = validate_and_check_ip("198.51.100.77")
    assert safe
    assert "safe to block" in reason


def test_protected_ips_contains_host_and_gateway():
    """Verify that get_all_protected_ips includes 127.0.0.1 and configured IPs."""
    protected = get_all_protected_ips()
    assert "127.0.0.1" in protected
    assert "::1" in protected


def test_rule_naming_convention():
    """Verify that Windows Firewall rules use the standard SSH Sentinel prefix."""
    rule_name = get_rule_name("198.51.100.88")
    assert rule_name == "SSH Sentinel - Block 198.51.100.88"


def test_block_attacker_ip_protected(test_db):
    """Attempting to block a protected IP must fail without creating firewall rules."""
    result = block_attacker_ip(
        ip="127.0.0.1",
        duration_minutes=5,
        incident_id=1,
    )
    assert result["success"] is False
    assert result["enforced"] is False
    assert "Loopback" in result["error"]


def test_block_attacker_ip_success(test_db):
    """When netsh firewall command succeeds, record must be saved with ACTIVE status."""
    with patch("app.services.windows_firewall_service.apply_firewall_rule") as mock_apply:
        mock_apply.return_value = (True, "Rule created and confirmed.")

        result = block_attacker_ip(
            ip="198.51.100.123",
            duration_minutes=5,
            incident_id=42,
            username="test_attacker",
        )

        assert result["success"] is True
        assert result["status"] == "ACTIVE"
        assert result["rule_name"] == "SSH Sentinel - Block 198.51.100.123"
        assert result["enforced"] is True

        # Verify database record
        responses = database.get_recent_response_actions(limit=5)
        assert len(responses) == 1
        assert responses[0]["action"] == "WINDOWS_FIREWALL_BLOCK"
        assert responses[0]["status"] == "ACTIVE"
        assert responses[0]["username"] == "test_attacker"


def test_block_attacker_ip_failure(test_db):
    """When netsh firewall command fails, record must be saved with FAILED status without raising an unhandled exception."""
    with patch("app.services.windows_firewall_service.apply_firewall_rule") as mock_apply:
        mock_apply.return_value = (False, "The requested operation requires elevation.")

        result = block_attacker_ip(
            ip="198.51.100.124",
            duration_minutes=5,
            incident_id=43,
            username="elev_test",
        )

        assert result["success"] is False
        assert result["status"] == "FAILED"
        assert "elevation" in result["error"]

        # Verify database recorded the failure
        responses = database.get_recent_response_actions(limit=5)
        assert len(responses) == 1
        assert responses[0]["action"] == "WINDOWS_FIREWALL_BLOCK"
        assert responses[0]["status"] == "FAILED"
