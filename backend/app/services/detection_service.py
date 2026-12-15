from datetime import datetime, timedelta, timezone
import threading
from app.services.response_agent_service import request_ip_block

from app.config import (
    FAILED_LOGIN_THRESHOLD,
    DETECTION_WINDOW_MINUTES,
    DISTRIBUTED_FAILURE_THRESHOLD,
    MIN_UNIQUE_SOURCE_IPS,
    AUTO_RESPONSE_ENABLED,
    ACCOUNT_LOCK_DURATION_MINUTES,
    CANARY_USERNAMES,
    STRIKE_WINDOW_MINUTES,
    STRIKE_1_DURATION_MINUTES,
    STRIKE_2_DURATION_MINUTES,
    STRIKE_3_DURATION_MINUTES,
)

from app.db.database import (
    find_existing_incident,
    insert_incident,
    escalate_incident,
    find_existing_distributed_incident,
    insert_distributed_incident,
    create_simulated_response_action,
    get_ip_strike_count,
)


from app.services.splunk_service import (
    search_failed_logins,
    search_distributed_failed_logins,
)


# A single lock prevents automatic and manual scans from overlapping.
_SCAN_LOCK = threading.Lock()

# ---------------------------------------
# Timestamp parsing
# ---------------------------------------

def parse_timestamp(value):
    """Parse Unix timestamps or ISO-formatted datetimes."""

    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)

    if not isinstance(value, str):
        raise ValueError("Timestamp must be a number or string.")

    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except ValueError:
        pass

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("Invalid timestamp format.") from error

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


# ---------------------------------------
# Canary and Recidivism Helpers
# ---------------------------------------

def is_canary_account(username: str) -> bool:
    """Check if the targeted username is a decoy/canary honeypot account."""
    if not username:
        return False
    return username.strip().lower() in CANARY_USERNAMES


def calculate_strike_tier(src_ip: str) -> tuple:
    """Calculate strike level and duration (in minutes) based on 1-hour recidivism history."""
    if not src_ip:
        return 1, ACCOUNT_LOCK_DURATION_MINUTES
    prior_strikes = get_ip_strike_count(src_ip, window_minutes=STRIKE_WINDOW_MINUTES)
    current_strike = prior_strikes + 1
    if current_strike == 1:
        return 1, STRIKE_1_DURATION_MINUTES
    elif current_strike == 2:
        return 2, STRIKE_2_DURATION_MINUTES
    else:
        return current_strike, STRIKE_3_DURATION_MINUTES


# ---------------------------------------
# Automated response integration
# ---------------------------------------

def trigger_automatic_response(
    incident_type,
    incident_id,
    username,
    severity,
    source_ips=None,
):
    """Trigger temporary firewall blocks for new HIGH severity incidents."""

    if severity != "HIGH":
        return {
            "triggered": False,
            "reason": "Automated response requires HIGH severity.",
        }

    if not AUTO_RESPONSE_ENABLED:
        return {
            "triggered": False,
            "reason": "Automated response is disabled in configuration.",
        }

    try:
        # Prepare IP targets (one IP for standard, multiple for distributed)
        targets = list(dict.fromkeys(source_ips or []))

        # Calculate strike tier and duration based on offender history
        first_ip = targets[0] if targets else None
        strike_num, duration = calculate_strike_tier(first_ip)

        # Preserve existing database response tracking with strike & duration
        response_id = create_simulated_response_action(
            incident_type=incident_type,
            incident_id=incident_id,
            username=username,
            duration_minutes=duration,
            strike=strike_num,
        )

        agent_results = []
        enforced_ips = []

        for ip in targets:
            try:
                result = request_ip_block(ip, duration_minutes=duration)
            except TypeError:
                result = request_ip_block(ip)

            agent_results.append({
                "ip": ip,
                **result,
            })

            if result.get("success"):
                enforced_ips.append(ip)

        return {
            "triggered": bool(enforced_ips),
            "response_id": response_id,
            "action": "TEMPORARY_FIREWALL_BLOCK",
            "status": "ACTIVE" if enforced_ips else "FAILED",
            "duration_minutes": duration,
            "strike": strike_num,
            "enforced_ips": enforced_ips,
            "agent_results": agent_results,
            "real_account_locked": False,
        }

    except Exception as error:
        # Incident remains recorded even if automated response fails
        return {
            "triggered": False,
            "reason": f"Response creation failed: {error}",
        }

# ---------------------------------------
# Existing per-IP detection
# ---------------------------------------

def evaluate_failed_logins(
    src_ip,
    username,
    failed_attempts,
    first_seen,
    last_seen,
):
    """Evaluate failed SSH logins from an individual source IP."""

    try:
        failed_attempts = int(failed_attempts)
        first_seen_dt = parse_timestamp(first_seen)
        last_seen_dt = parse_timestamp(last_seen)

    except (ValueError, TypeError, OSError, OverflowError) as error:
        raise ValueError(
            "Invalid failed-attempt count or timestamp."
        ) from error

    if failed_attempts < 0:
        raise ValueError("failed_attempts cannot be negative.")

    if last_seen_dt < first_seen_dt:
        raise ValueError("last_seen cannot be earlier than first_seen.")

    is_canary = is_canary_account(username)

    if not is_canary and failed_attempts < FAILED_LOGIN_THRESHOLD:
        return {
            "detected": False,
            "duplicate": False,
            "incident_created": False,
            "reason": "Failed login threshold not reached",
        }

    duration = last_seen_dt - first_seen_dt

    if duration > timedelta(minutes=DETECTION_WINDOW_MINUTES):
        return {
            "detected": False,
            "duplicate": False,
            "incident_created": False,
            "reason": "Failed attempts occurred outside the detection window",
        }

    normalized_first_seen = first_seen_dt.isoformat()
    normalized_last_seen = last_seen_dt.isoformat()

    existing_incident = find_existing_incident(
        src_ip=src_ip,
        username=username,
        first_seen=normalized_first_seen,
        last_seen=normalized_last_seen,
    )

    if existing_incident is not None:
        previous_severity = existing_incident["severity"]

        # Never downgrade an existing incident. Canary attacks escalate immediately to HIGH.
        severity = (
            "HIGH"
            if (is_canary or failed_attempts >= 10)
            else previous_severity
        )

        # Update the existing incident with the latest observed data.
        escalate_incident(
            incident_id=existing_incident["id"],
            failed_attempts=failed_attempts,
            last_seen=normalized_last_seen,
            severity=severity,
        )

        automated_response = {
            "triggered": False,
            "reason": "Incident not escalated to HIGH.",
        }

        # Trigger response only when the incident newly escalates to HIGH.
        if severity == "HIGH" and previous_severity != "HIGH":
            automated_response = trigger_automatic_response(
                incident_type="STANDARD",
                incident_id=existing_incident["id"],
                username=username,
                severity=severity,
                source_ips=[src_ip],
            )

        return {
            "detected": True,
            "incident_created": False,
            "incident_id": existing_incident["id"],
            "src_ip": src_ip,
            "username": username,
            "failed_attempts": failed_attempts,
            "severity": severity,
            "reason": (
                "Existing incident escalated to HIGH"
                if severity == "HIGH" and previous_severity != "HIGH"
                else "Existing incident updated; duplicate not created"
            ),
            "duplicate": True,
            "automated_response": automated_response,
        }

        # No existing incident found — create a new incident.
    severity = "HIGH" if (is_canary or failed_attempts >= 10) else "MEDIUM"

    incident_id = insert_incident(
        src_ip=src_ip,
        username=username,
        failed_attempts=failed_attempts,
        first_seen=normalized_first_seen,
        last_seen=normalized_last_seen,
        severity=severity,
    )

    automated_response = trigger_automatic_response(
        incident_type="STANDARD",
        incident_id=incident_id,
        username=username,
        severity=severity,
        source_ips=[src_ip],
    )

    reason = (
        f"Canary decoy account '{username}' targeted: zero-tolerance quarantine"
        if is_canary
        else "Repeated failed SSH logins detected"
    )

    return {
        "detected": True,
        "incident_created": True,
        "incident_id": incident_id,
        "src_ip": src_ip,
        "username": username,
        "failed_attempts": failed_attempts,
        "severity": severity,
        "reason": reason,
        "is_canary": is_canary,
        "duplicate": False,
        "automated_response": automated_response,
    }

# ---------------------------------------
# Distributed attack detection
# ---------------------------------------

def evaluate_distributed_failed_logins(event):
    """
    Detect coordinated SSH failures from multiple source IPs
    targeting the same username.
    """

    try:
        username = event["username"]
        failed_attempts = int(event["failed_attempts"])

        raw_source_ips = event["source_ips"]

        if isinstance(raw_source_ips, str):
            raw_source_ips = [raw_source_ips]

        source_ips = sorted(set(raw_source_ips))
        unique_source_ips = int(event["unique_source_ips"])

        first_seen_dt = parse_timestamp(event["first_seen"])
        last_seen_dt = parse_timestamp(event["last_seen"])

        simulation_id = event.get("simulation_id")

    except (KeyError, ValueError, TypeError, OSError, OverflowError) as error:
        raise ValueError(
            f"Invalid distributed event data: {error}"
        ) from error

    if failed_attempts < 0 or unique_source_ips < 0:
        raise ValueError("Attempt and source counts cannot be negative.")

    if unique_source_ips != len(source_ips):
        raise ValueError("Unique source IP count does not match source list.")

    if last_seen_dt < first_seen_dt:
        raise ValueError("last_seen cannot be earlier than first_seen.")

    duration = last_seen_dt - first_seen_dt

    # Check total failed attempts.
    if failed_attempts < DISTRIBUTED_FAILURE_THRESHOLD:
        return {
            "detected": False,
            "duplicate": False,
            "incident_created": False,
            "username": username,
            "reason": "Distributed failure threshold not reached",
        }

    # Check number of distinct source IPs.
    if unique_source_ips < MIN_UNIQUE_SOURCE_IPS:
        return {
            "detected": False,
            "duplicate": False,
            "incident_created": False,
            "username": username,
            "reason": "Minimum unique source IP threshold not reached",
        }

    # Check detection window.
    if duration > timedelta(minutes=DETECTION_WINDOW_MINUTES):
        return {
            "detected": False,
            "duplicate": False,
            "incident_created": False,
            "username": username,
            "reason": "Distributed attempts occurred outside detection window",
        }

    normalized_first_seen = first_seen_dt.isoformat()
    normalized_last_seen = last_seen_dt.isoformat()

    # Prevent duplicate incidents.
    existing_incident = find_existing_distributed_incident(
        username=username,
        first_seen=normalized_first_seen,
        last_seen=normalized_last_seen,
        simulation_id=simulation_id,
    )

    if existing_incident is not None:
        return {
            "detected": True,
            "incident_created": False,
            "incident_id": existing_incident["id"],
            "username": username,
            "failed_attempts": failed_attempts,
            "unique_source_ips": unique_source_ips,
            "source_ips": source_ips,
            "severity": existing_incident["severity"],
            "reason": "Existing distributed incident found",
            "duplicate": True,
            "automated_response": {
                "triggered": False,
                "reason": "Existing incident; no new response initiated.",
            },
        }

    # Distributed attack detected.
    severity = "HIGH"

    incident_id = insert_distributed_incident(
        username=username,
        failed_attempts=failed_attempts,
        unique_source_ips=unique_source_ips,
        source_ips=source_ips,
        first_seen=normalized_first_seen,
        last_seen=normalized_last_seen,
        severity=severity,
        simulation_id=simulation_id,
    )

    # This is simulated protection only; it does not modify a real account.
    automated_response = trigger_automatic_response(
        incident_type="DISTRIBUTED",
        incident_id=incident_id,
        username=username,
        severity=severity,
        source_ips=source_ips,
    )

    return {
        "detected": True,
        "incident_created": True,
        "incident_id": incident_id,
        "username": username,
        "failed_attempts": failed_attempts,
        "unique_source_ips": unique_source_ips,
        "source_ips": source_ips,
        "simulation_id": simulation_id,
        "severity": severity,
        "reason": "Coordinated distributed SSH attack detected",
        "duplicate": False,
        "automated_response": automated_response,
    }


# ---------------------------------------
# Combined detection scan
# ---------------------------------------

def _count_results(results):
    """Return accurate counts for qualifying groups, new incidents and duplicates."""

    qualifying = sum(1 for result in results if result.get("detected"))
    created = sum(1 for result in results if result.get("incident_created"))
    duplicates = sum(1 for result in results if result.get("duplicate"))

    return {
        "qualifying_event_groups": qualifying,
        "new_incidents_created": created,
        "existing_incidents_matched": duplicates,
    }


def _scan_splunk_for_attacks_unlocked():
    """Run the underlying per-IP and distributed detection scan.

    The search functions return aggregated groups (for example, one group
    per source-IP/username pair), not individual raw SSH log lines.
    """

    # Per-IP detection. Each item is an aggregated event group.
    events = search_failed_logins()
    standard_results = []

    for event in events:
        try:
            result = evaluate_failed_logins(
                src_ip=event["src_ip"],
                username=event["username"],
                failed_attempts=event["failed_attempts"],
                first_seen=event["first_seen"],
                last_seen=event["last_seen"],
            )

            standard_results.append(result)

        except (KeyError, ValueError, TypeError) as error:
            standard_results.append({
                "detected": False,
                "incident_created": False,
                "duplicate": False,
                "reason": f"Invalid event data: {error}",
            })

    # Distributed attack detection. Each item is an aggregated username group.
    distributed_events = search_distributed_failed_logins()
    distributed_results = []

    for event in distributed_events:
        try:
            result = evaluate_distributed_failed_logins(event)
            distributed_results.append(result)

        except (KeyError, ValueError, TypeError) as error:
            distributed_results.append({
                "detected": False,
                "incident_created": False,
                "duplicate": False,
                "reason": f"Invalid distributed event data: {error}",
            })

    standard_counts = _count_results(standard_results)
    distributed_counts = _count_results(distributed_results)

    return {
        # Compatibility fields retained for the existing frontend.
        # These count aggregated groups, not individual raw SSH log lines.
        "events_scanned": len(events),
        "standard_incidents_detected": standard_counts["new_incidents_created"],
        "distributed_events_scanned": len(distributed_events),
        "distributed_incidents_detected": distributed_counts["new_incidents_created"],

        # Explicit counters make scan results easier to interpret.
        "event_groups_scanned": len(events),
        "standard_qualifying_event_groups": standard_counts["qualifying_event_groups"],
        "standard_new_incidents_created": standard_counts["new_incidents_created"],
        "standard_existing_incidents_matched": standard_counts["existing_incidents_matched"],

        "distributed_event_groups_scanned": len(distributed_events),
        "distributed_qualifying_event_groups": distributed_counts["qualifying_event_groups"],
        "distributed_new_incidents_created": distributed_counts["new_incidents_created"],
        "distributed_existing_incidents_matched": distributed_counts["existing_incidents_matched"],

        "standard_results": standard_results,
        "distributed_results": distributed_results,
    }


def scan_splunk_for_attacks():
    """Run one scan, refusing overlapping manual/background scans."""
    if not _SCAN_LOCK.acquire(blocking=False):
        return {
            "scan_skipped": True,
            "reason": "A detection scan is already running.",
        }
    try:
        result = _scan_splunk_for_attacks_unlocked()
        result["scan_skipped"] = False
        return result
    finally:
        _SCAN_LOCK.release()


# ---------------------------------------
# Standalone execution
# ---------------------------------------

if __name__ == "__main__":
    summary = scan_splunk_for_attacks()

    print("\n--- SSH Detection Summary ---")
    print("Standard event groups scanned:", summary["event_groups_scanned"])
    print("Standard qualifying groups:", summary["standard_qualifying_event_groups"])
    print("New standard incidents:", summary["standard_new_incidents_created"])
    print("Existing standard incidents matched:", summary["standard_existing_incidents_matched"])

    print("Distributed event groups scanned:", summary["distributed_event_groups_scanned"])
    print("Distributed qualifying groups:", summary["distributed_qualifying_event_groups"])
    print("New distributed incidents:", summary["distributed_new_incidents_created"])
    print("Existing distributed incidents matched:", summary["distributed_existing_incidents_matched"])

    print("\n--- Standard Results ---")
    for result in summary["standard_results"]:
        print(result)

    print("\n--- Distributed Results ---")
    for result in summary["distributed_results"]:
        print(result)
