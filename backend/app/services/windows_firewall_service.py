import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional, Set, Tuple

from app.config import (
    AUTO_RESPONSE_ENABLED,
    FIREWALL_BLOCK_DURATION_MINUTES,
    FIREWALL_RULE_PREFIX,
    PROTECTED_IPS,
    SSH_TARGET_PORT,
)
from app.db.database import get_db_connection

logger = logging.getLogger("ssh_sentinel.firewall")


# ---------------------------------------------------------------------------
# Dynamic IP Discovery (Host Machine & Gateway)
# ---------------------------------------------------------------------------

def get_local_host_ips() -> Set[str]:
    """Dynamically discover all IP addresses assigned to this Windows machine."""
    ips = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            ips.add(ip)
    except Exception as error:
        logger.warning(f"Could not resolve hostname IPs: {error}")

    try:
        # Also query using socket.gethostbyname_ex
        _, _, host_ips = socket.gethostbyname_ex(socket.gethostname())
        for ip in host_ips:
            ips.add(ip)
    except Exception:
        pass

    return ips


def get_default_gateways() -> Set[str]:
    """Dynamically query the default gateway IPv4 addresses from Windows."""
    gateways = set()
    try:
        output = subprocess.run(
            ["netsh", "interface", "ipv4", "show", "config"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if output.returncode == 0:
            for match in re.finditer(
                r"Default Gateway:\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
                output.stdout,
                re.IGNORECASE,
            ):
                gateway = match.group(1).strip()
                if gateway and gateway != "0.0.0.0":
                    gateways.add(gateway)
    except Exception as error:
        logger.warning(f"Could not discover default gateway: {error}")

    return gateways


def get_all_protected_ips() -> Set[str]:
    """
    Combine loopback, local machine IPs, default gateways, and
    explicitly configured protected IPs from the environment.
    """
    protected = set()
    # 1. Local host IPs
    protected.update(get_local_host_ips())
    # 2. Gateways (unless explicitly allowed for mobile hotspot testing)
    allow_gw = os.getenv("ALLOW_GATEWAY_BLOCK", "false").lower() in ("true", "1", "yes")
    if not allow_gw:
        protected.update(get_default_gateways())
    # 3. Explicit config from .env
    for ip in PROTECTED_IPS:
        ip_clean = ip.strip()
        if ip_clean:
            protected.add(ip_clean)

    return protected


# ---------------------------------------------------------------------------
# IP Address Validation and Protection Verification
# ---------------------------------------------------------------------------

def validate_and_check_ip(ip_str: str) -> Tuple[bool, str, Optional[object]]:
    """
    Validate that an IP is well-formed and confirm it is safe to block.
    Returns (is_safe_to_block: bool, reason: str, ip_obj).
    """
    if not ip_str or not isinstance(ip_str, str):
        return False, "IP address must be a non-empty string.", None

    ip_str = ip_str.strip()

    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address format: '{ip_str}'", None

    # Check loopback
    if ip_obj.is_loopback:
        return False, f"Loopback address '{ip_str}' cannot be blocked.", ip_obj

    # Check unspecified (0.0.0.0, ::)
    if ip_obj.is_unspecified:
        return False, f"Unspecified address '{ip_str}' cannot be blocked.", ip_obj

    # Check multicast
    if ip_obj.is_multicast:
        return False, f"Multicast address '{ip_str}' cannot be blocked.", ip_obj

    # Check broadcast / reserved
    if ip_obj.is_reserved:
        return False, f"Reserved address '{ip_str}' cannot be blocked.", ip_obj

    if ip_str in {"255.255.255.255", "0.0.0.0"}:
        return False, f"Broadcast/unspecified address '{ip_str}' cannot be blocked.", ip_obj

    # Check against host machine IPs, gateways, and explicit protected list
    all_protected = get_all_protected_ips()
    if ip_str in all_protected:
        return (
            False,
            f"IP address '{ip_str}' is in the protected IP list (local machine/gateway/admin).",
            ip_obj,
        )

    return True, "IP is valid and safe to block.", ip_obj


# ---------------------------------------------------------------------------
# Windows Defender Firewall Command Helpers
# ---------------------------------------------------------------------------

def get_rule_name(ip: str) -> str:
    """Generate a consistent Windows Defender Firewall rule name for an IP."""
    return f"{FIREWALL_RULE_PREFIX} {ip.strip()}"


def check_rule_exists(ip: str) -> bool:
    """Check whether a block rule for the given IP exists in Windows Firewall."""
    rule_name = get_rule_name(ip)
    try:
        result = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "show",
                "rule",
                f"name={rule_name}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        return result.returncode == 0 and "Rule Name:" in result.stdout
    except Exception as error:
        logger.error(f"Error checking Windows Firewall rule: {error}")
        return False


def apply_firewall_rule(ip: str) -> Tuple[bool, str]:
    """
    Create an inbound block rule for this IP on TCP port 22 in Windows Firewall.
    Uses argument lists (no shell=True) for safety.
    """
    rule_name = get_rule_name(ip)

    # If the rule already exists, verify and return
    if check_rule_exists(ip):
        return True, f"Firewall rule '{rule_name}' already active."

    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        "protocol=TCP",
        f"localport={SSH_TARGET_PORT}",
        f"remoteip={ip}",
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )

        output = (result.stdout or "") + (result.stderr or "")

        if result.returncode == 0 or "Ok." in output:
            # Confirm rule was actually registered
            if check_rule_exists(ip):
                logger.info(f"Successfully applied Windows Firewall rule: {rule_name}")
                return True, f"Firewall rule '{rule_name}' created and confirmed."
            else:
                return (
                    False,
                    f"Command reported success but rule '{rule_name}' was not found in firewall.",
                )

        if "requires elevation" in output.lower():
            err_msg = (
                "Windows Defender Firewall rule creation requires Administrator privileges. "
                "Please run the backend from an elevated terminal (Run as Administrator)."
            )
            logger.error(err_msg)
            return False, err_msg

        return False, f"Firewall command failed: {output.strip()}"

    except Exception as error:
        err_msg = f"Failed to execute Windows Firewall command: {error}"
        logger.exception(err_msg)
        return False, err_msg


def remove_firewall_rule(ip: str) -> Tuple[bool, str]:
    """
    Remove the inbound block rule for this IP from Windows Defender Firewall.
    """
    rule_name = get_rule_name(ip)

    if not check_rule_exists(ip):
        return True, f"Rule '{rule_name}' is not present in Windows Firewall."

    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name={rule_name}",
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )

        output = (result.stdout or "") + (result.stderr or "")

        if result.returncode == 0 or "Deleted" in output or "Ok." in output:
            logger.info(f"Successfully removed Windows Firewall rule: {rule_name}")
            return True, f"Rule '{rule_name}' removed."

        # If rule is no longer there, consider it deleted
        if not check_rule_exists(ip):
            return True, f"Rule '{rule_name}' successfully removed."

        return False, f"Failed to delete firewall rule: {output.strip()}"

    except Exception as error:
        logger.exception(f"Error removing firewall rule: {error}")
        return False, str(error)


# ---------------------------------------------------------------------------
# High-Level Blocking and Database Tracking
# ---------------------------------------------------------------------------

def block_attacker_ip(
    ip: str,
    duration_minutes: int = FIREWALL_BLOCK_DURATION_MINUTES,
    incident_id: Optional[int] = None,
    incident_type: str = "STANDARD",
    username: str = "unknown",
) -> dict:
    """
    Main entry point for blocking an attacker's IP:
    1. Validates IP syntax and safety against protected IPs.
    2. Enforces Windows Defender Firewall block rule.
    3. Confirms rule enforcement.
    4. Records the active block or failure in the database.
    5. Returns result dictionary.
    """
    is_safe, reason, _ = validate_and_check_ip(ip)

    if not is_safe:
        logger.warning(f"Block refused for IP {ip}: {reason}")
        return {
            "success": False,
            "ip": ip,
            "error": reason,
            "status": "PROTECTED_OR_INVALID",
            "enforced": False,
        }

    duration = max(int(duration_minutes or FIREWALL_BLOCK_DURATION_MINUTES), 1)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=duration)
    now_str = now.isoformat()
    expires_str = expires.isoformat()
    rule_name = get_rule_name(ip)

    # Enforce Windows Defender Firewall block
    enforced, enforcement_msg = apply_firewall_rule(ip)

    connection = get_db_connection()
    try:
        if enforced:
            details = {
                "rule_name": rule_name,
                "port": SSH_TARGET_PORT,
                "protocol": "TCP",
                "source_ip": ip,
                "duration_minutes": duration,
                "backend": "WINDOWS_DEFENDER_FIREWALL",
                "message": enforcement_msg,
            }

            # Check if active record already exists for this IP/incident
            existing = connection.execute(
                """
                SELECT id FROM response_actions
                WHERE incident_type = ?
                  AND incident_id = ?
                  AND status = 'ACTIVE'
                ORDER BY id DESC LIMIT 1
                """,
                (incident_type, incident_id or 0),
            ).fetchone()

            if existing:
                # Update expiration on existing active action
                connection.execute(
                    """
                    UPDATE response_actions
                    SET expires_at = ?, details = ?
                    WHERE id = ?
                    """,
                    (expires_str, json.dumps(details), existing["id"]),
                )
                response_id = existing["id"]
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO response_actions (
                        incident_type, incident_id, username,
                        action, status, created_at, expires_at, details
                    )
                    VALUES (?, ?, ?, 'WINDOWS_FIREWALL_BLOCK', 'ACTIVE', ?, ?, ?)
                    """,
                    (
                        incident_type,
                        incident_id or 0,
                        username,
                        now_str,
                        expires_str,
                        json.dumps(details),
                    ),
                )
                response_id = cursor.lastrowid

            connection.commit()

            return {
                "success": True,
                "ip": ip,
                "response_id": response_id,
                "action": "WINDOWS_FIREWALL_BLOCK",
                "status": "ACTIVE",
                "rule_name": rule_name,
                "duration_minutes": duration,
                "created_at": now_str,
                "expires_at": expires_str,
                "enforced": True,
                "message": enforcement_msg,
            }

        else:
            # Enforcement failed - record failure in database
            details = {
                "rule_name": rule_name,
                "port": SSH_TARGET_PORT,
                "protocol": "TCP",
                "source_ip": ip,
                "error": enforcement_msg,
                "backend": "WINDOWS_DEFENDER_FIREWALL",
            }

            cursor = connection.execute(
                """
                INSERT INTO response_actions (
                    incident_type, incident_id, username,
                    action, status, created_at, expires_at, details
                )
                VALUES (?, ?, ?, 'WINDOWS_FIREWALL_BLOCK', 'FAILED', ?, ?, ?)
                """,
                (
                    incident_type,
                    incident_id or 0,
                    username,
                    now_str,
                    now_str,
                    json.dumps(details),
                ),
            )
            response_id = cursor.lastrowid
            connection.commit()

            return {
                "success": False,
                "ip": ip,
                "response_id": response_id,
                "action": "WINDOWS_FIREWALL_BLOCK",
                "status": "FAILED",
                "rule_name": rule_name,
                "error": enforcement_msg,
                "enforced": False,
            }

    finally:
        connection.close()


def unblock_expired_ips() -> int:
    """
    Find expired active response actions.
    Mark EXPIRED only after firewall rule removal is confirmed.
    Failed removals remain ACTIVE so the worker can retry.
    """
    now_str = datetime.now(timezone.utc).isoformat()
    connection = get_db_connection()
    unblocked_count = 0

    try:
        cursor = connection.execute(
            """
            SELECT id, action, details
            FROM response_actions
            WHERE status = 'ACTIVE'
              AND expires_at <= ?
            """,
            (now_str,),
        )
        expired_rows = cursor.fetchall()

        for row in expired_rows:
            details_raw = row["details"]
            source_ip = None

            if details_raw:
                try:
                    details = json.loads(details_raw)
                    source_ip = details.get("source_ip")
                except Exception as error:
                    logger.error(
                        f"Could not parse response action details for ID {row['id']}: {error}"
                    )

            if not source_ip:
                logger.error(
                    f"Cannot expire response action ID {row['id']}: source IP missing."
                )
                continue

            # Attempt removal and verify the outcome.
            removed, removal_message = remove_firewall_rule(source_ip)

            if not removed:
                logger.error(
                    f"Firewall rule removal failed for {source_ip}. "
                    f"Response action ID {row['id']} remains ACTIVE for retry. "
                    f"Details: {removal_message}"
                )
                continue

            # Only mark EXPIRED after removal is confirmed.
            connection.execute(
                """
                UPDATE response_actions
                SET status = 'EXPIRED'
                WHERE id = ?
                """,
                (row["id"],),
            )
            unblocked_count += 1

        connection.commit()

        if unblocked_count > 0:
            logger.info(
                f"Successfully removed and expired {unblocked_count} firewall block(s)."
            )

        return unblocked_count

    finally:
        connection.close()


def sync_firewall_rules_on_startup():
    """
    Perform a clean synchronization when the backend starts up:
    1. Mark any past-due response actions as EXPIRED and remove rules.
    2. Ensure any currently ACTIVE rules are still enforced in Windows Firewall.
    """
    logger.info("Initializing Windows Defender Firewall response synchronization...")
    # First unblock any that expired while the backend was offline
    unblock_expired_ips()

    # Query currently active blocks and ensure firewall rules exist
    now_str = datetime.now(timezone.utc).isoformat()
    connection = get_db_connection()
    try:
        cursor = connection.execute(
            """
            SELECT id, details
            FROM response_actions
            WHERE status = 'ACTIVE'
              AND expires_at > ?
            """,
            (now_str,),
        )
        active_rows = cursor.fetchall()

        for row in active_rows:
            if not row["details"]:
                continue
            try:
                details = json.loads(row["details"])
                ip = details.get("source_ip")
                if ip and not check_rule_exists(ip):
                    logger.info(f"Re-enforcing active block rule on startup for {ip}")
                    apply_firewall_rule(ip)
            except Exception as error:
                logger.warning(f"Error checking active rule on startup: {error}")

    finally:
        connection.close()
