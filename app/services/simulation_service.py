import uuid
from datetime import datetime, timedelta
from pathlib import Path

from app import config


VALID_COORDINATION_MODES = {"round_robin", "sequential"}
MAX_BOTS = 20
MAX_ATTEMPTS_PER_BOT = 20
MIN_PASSWORD_LENGTH = 4
MAX_PASSWORD_LENGTH = 32


def generate_simulation(
    number_of_bots=None,
    attempts_per_bot=None,
    coordination_mode="round_robin",
    password_length=8,
):
    """Generate synthetic SSH failure events; no credentials are created or submitted.

    password_length is demonstration metadata only. Each event has a unique event ID
    and per-bot sequence number, not a password candidate.
    """
    number_of_bots = (
        config.NUMBER_OF_BOTS if number_of_bots is None else number_of_bots
    )
    attempts_per_bot = (
        config.ATTEMPTS_PER_BOT if attempts_per_bot is None else attempts_per_bot
    )

    if not 1 <= number_of_bots <= MAX_BOTS:
        raise ValueError(f"number_of_bots must be between 1 and {MAX_BOTS}.")
    if not 1 <= attempts_per_bot <= MAX_ATTEMPTS_PER_BOT:
        raise ValueError(
            f"attempts_per_bot must be between 1 and {MAX_ATTEMPTS_PER_BOT}."
        )
    if coordination_mode not in VALID_COORDINATION_MODES:
        raise ValueError("coordination_mode must be round_robin or sequential.")
    if not MIN_PASSWORD_LENGTH <= password_length <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"password_length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}."
        )

    simulation_id = str(uuid.uuid4())
    bots = [
        {
            "bot_id": f"BOT-{i + 1}",
            "src_ip": f"10.10.0.{11 + i}",
            "attempts": attempts_per_bot,
        }
        for i in range(number_of_bots)
    ]

    # Construct an event schedule. This models coordination, not credential sharing.
    scheduled_events = []
    if coordination_mode == "round_robin":
        for attempt_number in range(1, attempts_per_bot + 1):
            for bot in bots:
                scheduled_events.append((bot, attempt_number))
    else:
        for bot in bots:
            for attempt_number in range(1, attempts_per_bot + 1):
                scheduled_events.append((bot, attempt_number))

    start_time = datetime.now().replace(microsecond=0)
    log_lines = []
    event_summaries = []

    # One-second spacing keeps the maximum supported run within the default
    # five-minute detection window (400 events span 399 seconds, so use 0.5 sec).
    # Splunk timestamps have one-second precision; use the same timestamp for
    # events in a half-second slot and preserve order through event_id/port.
    for index, (bot, attempt_number) in enumerate(scheduled_events):
        timestamp = start_time + timedelta(seconds=index // 2)
        event_id = str(uuid.uuid4())
        port = 50000 + index

        log_line = (
            f"{timestamp.strftime('%b %d %H:%M:%S')} "
            f"ubuntu sshd[1234]: "
            f"Failed password for {config.TARGET_USERNAME} "
            f"from {bot['src_ip']} port {port} ssh2 "
            f"sim_id={simulation_id} "
            f"event_id={event_id} "
            f"bot_id={bot['bot_id']} "
            f"attempt_number={attempt_number} "
            f"coordination_mode={coordination_mode} "
            f"sim_password_length={password_length}"
        )
        log_lines.append(log_line)
        event_summaries.append({
            "bot_id": bot["bot_id"],
            "source_ip": bot["src_ip"],
            "attempt_number": attempt_number,
            "event_id": event_id,
        })

    output_directory = Path(config.OUTPUT_FILE).parent
    output_directory.mkdir(parents=True, exist_ok=True)
    output_file = output_directory / f"ssh_simulation_{simulation_id}.log"

    with output_file.open("w", encoding="utf-8") as file:
        for line in log_lines:
            file.write(line + "\n")

    bot_summary = [
        {
            "bot_id": bot["bot_id"],
            "source_ip": bot["src_ip"],
            "events_generated": attempts_per_bot,
        }
        for bot in bots
    ]

    return {
        "status": "completed",
        "simulation_id": simulation_id,
        "simulation_type": "synthetic_ssh_failure_events",
        "number_of_bots": number_of_bots,
        "attempts_per_bot": attempts_per_bot,
        "total_events": len(log_lines),
        "coordination_mode": coordination_mode,
        "simulated_password_length": password_length,
        "passwords_generated": False,
        "credentials_submitted": False,
        "target_username": config.TARGET_USERNAME,
        "target_ip": config.TARGET_IP,
        "unique_source_ips": number_of_bots,
        "bots": bot_summary,
        "event_schedule_preview": event_summaries[: min(20, len(event_summaries))],
        "output_file": str(output_file),
        "events": log_lines,
    }
