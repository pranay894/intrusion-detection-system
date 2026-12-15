
import os
from dotenv import load_dotenv
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

ENV_FILE = PROJECT_ROOT / ".env"
load_dotenv(ENV_FILE, override=True)

# -----------------------------------
# Ubuntu Response Agent
# -----------------------------------

SSH_SENTINEL_AGENT_URL = os.getenv(
    "SSH_SENTINEL_AGENT_URL",
    "https://pranaydada-VirtualBox.local:9000"
)

SSH_SENTINEL_AGENT_API_KEY = os.getenv(
    "SSH_SENTINEL_AGENT_API_KEY",
    ""
)

# -----------------------------------
# Application settings
# -----------------------------------

APP_NAME = os.getenv(
    "APP_NAME",
    "SSH Brute-Force Detection Backend"
)

APP_ENV = os.getenv("APP_ENV", "development")

# -----------------------------------
# Splunk connection settings
# -----------------------------------

SPLUNK_HOST = os.getenv(
    "SPLUNK_HOST",
    "https://127.0.0.1:8089"
)

SPLUNK_VERIFY_TLS = (
    os.getenv("SPLUNK_VERIFY_TLS", "false").lower() == "true"
)

# -----------------------------------
# Detection settings
# -----------------------------------

FAILED_LOGIN_THRESHOLD = int(
    os.getenv("FAILED_LOGIN_THRESHOLD", "5")
)

DETECTION_WINDOW_MINUTES = int(
    os.getenv("DETECTION_WINDOW_MINUTES", "5")
)

# Distributed attack detection
DISTRIBUTED_FAILURE_THRESHOLD = int(
    os.getenv("DISTRIBUTED_FAILURE_THRESHOLD", "10")
)

MIN_UNIQUE_SOURCE_IPS = int(
    os.getenv("MIN_UNIQUE_SOURCE_IPS", "3")
)

# Canary / Honey-User Deception settings
CANARY_USERNAMES = [
    u.strip().lower()
    for u in os.getenv("CANARY_USERNAMES", "root, guest, support, pi, oracle, ftp").split(",")
    if u.strip()
]

# Progressive Recidivism Strike durations (in minutes)
STRIKE_WINDOW_MINUTES = int(os.getenv("STRIKE_WINDOW_MINUTES", "60"))
STRIKE_1_DURATION_MINUTES = int(os.getenv("STRIKE_1_DURATION_MINUTES", "5"))
STRIKE_2_DURATION_MINUTES = int(os.getenv("STRIKE_2_DURATION_MINUTES", "15"))
STRIKE_3_DURATION_MINUTES = int(os.getenv("STRIKE_3_DURATION_MINUTES", "60"))
MAX_FIREWALL_DURATION_MINUTES = int(os.getenv("MAX_FIREWALL_DURATION_MINUTES", "1440"))

# -----------------------------------
# Automated response settings
# -----------------------------------

AUTO_RESPONSE_ENABLED = (
    os.getenv("AUTO_RESPONSE_ENABLED", "false").lower() in ("true", "1", "yes", "truetrue")
)

ACCOUNT_LOCK_DURATION_MINUTES = int(
    os.getenv("ACCOUNT_LOCK_DURATION_MINUTES", "5")
)

FIREWALL_BLOCK_DURATION_MINUTES = ACCOUNT_LOCK_DURATION_MINUTES
FIREWALL_RULE_PREFIX = os.getenv("FIREWALL_RULE_PREFIX", "SSH Sentinel - Block").strip('"\'')
SSH_TARGET_PORT = int(os.getenv("SSH_TARGET_PORT", "22"))
PROTECTED_IPS = [
    ip.strip()
    for ip in os.getenv("PROTECTED_IPS", "127.0.0.1, ::1, 10.187.13.5, 10.187.13.254").split(",")
    if ip.strip()
]

# -----------------------------------
# Bot simulation settings
# -----------------------------------

NUMBER_OF_BOTS = int(
    os.getenv("NUMBER_OF_BOTS", "5")
)

ATTEMPTS_PER_BOT = int(
    os.getenv("ATTEMPTS_PER_BOT", "4")
)

TARGET_USERNAME = os.getenv(
    "TARGET_USERNAME", "admin"
)

TARGET_IP = os.getenv(
    "TARGET_IP", "192.168.56.10"
)

BOT_IPS = [
    f"10.10.0.{i}"
    for i in range(11, 11 + NUMBER_OF_BOTS)
]

ATTACK_TYPE = "distributed_bruteforce"

OUTPUT_FILE = PROJECT_ROOT / "logs" / "ssh_auth.log"

# -----------------------------------
# Configuration validation
# -----------------------------------

if NUMBER_OF_BOTS < 1:
    raise ValueError("NUMBER_OF_BOTS must be at least 1")

if ATTEMPTS_PER_BOT < 1:
    raise ValueError("ATTEMPTS_PER_BOT must be at least 1")

if len(BOT_IPS) != NUMBER_OF_BOTS:
    raise ValueError("Bot IP configuration mismatch")

# -----------------------------------
# Display configuration
# -----------------------------------

if __name__ == "__main__":

    print("Application:", APP_NAME)
    print("Environment:", APP_ENV)

    print("\nSplunk Configuration")
    print("Splunk Host:", SPLUNK_HOST)
    print("TLS Verification:", SPLUNK_VERIFY_TLS)

    print("\nDetection Configuration")
    print("Failed Login Threshold:", FAILED_LOGIN_THRESHOLD)
    print("Detection Window:", DETECTION_WINDOW_MINUTES)
    print("Distributed Failure Threshold:",
          DISTRIBUTED_FAILURE_THRESHOLD)
    print("Minimum Unique IPs:", MIN_UNIQUE_SOURCE_IPS)

    print("\nResponse Configuration")
    print("Auto Response:", AUTO_RESPONSE_ENABLED)
    print("Account Lock Duration:",
          ACCOUNT_LOCK_DURATION_MINUTES)

    print("\nSimulation Configuration")
    print("Number of Bots:", NUMBER_OF_BOTS)
    print("Attempts per Bot:", ATTEMPTS_PER_BOT)
    print("Total Events:", NUMBER_OF_BOTS * ATTEMPTS_PER_BOT)
    print("Target Username:", TARGET_USERNAME)
    print("Target IP:", TARGET_IP)
    print("Bot IPs:", BOT_IPS)
    print("Output File:", OUTPUT_FILE)

# -----------------------------------
# Automatic detection scheduler
# -----------------------------------

AUTO_DETECTION_ENABLED = (
    os.getenv("AUTO_DETECTION_ENABLED", "false").lower() == "true"
)
DETECTION_INTERVAL_SECONDS = int(
    os.getenv("DETECTION_INTERVAL_SECONDS", "30")
)
if DETECTION_INTERVAL_SECONDS < 5:
    raise ValueError("DETECTION_INTERVAL_SECONDS must be at least 5")

