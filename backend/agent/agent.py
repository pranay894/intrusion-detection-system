import os
import re
import time
import socket
import ipaddress
import logging
import threading
import subprocess
from pathlib import Path
from datetime import datetime, timezone

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

# =========================================================
# CONFIGURATION
# =========================================================

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(ENV_FILE, override=True)

AGENT_API_KEY = os.getenv("SSH_SENTINEL_AGENT_API_KEY", "")
MAX_DURATION_MINUTES = int(os.getenv("MAX_FIREWALL_DURATION_MINUTES", "1440"))
CLEANUP_INTERVAL_SECONDS = 2
MAX_HISTORY = 500

FIREWALL_RULE_PREFIX = os.getenv("FIREWALL_RULE_PREFIX", "SSH Sentinel - Block").strip('"\'')
SSH_TARGET_PORT = int(os.getenv("SSH_TARGET_PORT", "22"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

app = FastAPI(
    title="SSH Sentinel Response Agent",
    version="2.0.0"
)

# =========================================================
# RESPONSE STORAGE
# =========================================================

active_responses = {}
response_history = []
registry_lock = threading.Lock()


class ResponseRequest(BaseModel):
    ip: str
    duration_minutes: int = Field(default=5, ge=1, le=MAX_DURATION_MINUTES)


# =========================================================
# PROTECTED IP & FIREWALL HELPERS
# =========================================================

def utc_now():
    return datetime.now(timezone.utc)


def get_local_protected_ips():
    """Retrieve host IPs and default gateway to prevent self-lockout."""
    protected = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            protected.add(info[4][0])
    except Exception:
        pass

    allow_gw = os.getenv("ALLOW_GATEWAY_BLOCK", "false").lower() in ("true", "1", "yes")
    if not allow_gw:
        try:
            # Dynamically discover default gateway
            gw_out = subprocess.run(
                ["netsh", "interface", "ipv4", "show", "config"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            if gw_out.returncode == 0:
                for match in re.finditer(r"Default Gateway:\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", gw_out.stdout, re.IGNORECASE):
                    gw = match.group(1).strip()
                    if gw and gw != "0.0.0.0":
                        protected.add(gw)
        except Exception:
            pass

    try:
        # Also parse configured PROTECTED_IPS from .env
        raw = os.getenv("PROTECTED_IPS", "127.0.0.1, ::1")
        for item in raw.split(","):
            clean = item.strip()
            if clean:
                protected.add(clean)
    except Exception:
        pass

    return protected


def validate_ip(value: str) -> str:
    try:
        parsed = ipaddress.ip_address(value.strip())

        # Prevent accidental loopback, unspecified, multicast, or broadcast
        if (
            parsed.is_loopback
            or parsed.is_unspecified
            or parsed.is_multicast
            or parsed.is_reserved
        ):
            raise HTTPException(
                status_code=400,
                detail="This IP address type (loopback/multicast/reserved) cannot be blocked."
            )

        str_ip = str(parsed)
        if str_ip in get_local_protected_ips():
            raise HTTPException(
                status_code=400,
                detail=f"IP address {str_ip} is in the protected IP list (host machine or gateway)."
            )

        return str_ip

    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address format")


def authenticate(api_key: str):
    if not AGENT_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Agent API key is not configured"
        )

    if api_key != AGENT_API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )


def get_rule_name(ip: str) -> str:
    return f"{FIREWALL_RULE_PREFIX} {ip.strip()}"


def check_rule_exists(ip: str) -> bool:
    rule_name = get_rule_name(ip)
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5
        )
        return res.returncode == 0 and "Rule Name:" in res.stdout
    except Exception:
        return False


def apply_firewall_rule(ip: str) -> tuple[bool, str]:
    rule_name = get_rule_name(ip)

    if check_rule_exists(ip):
        return True, f"Firewall rule '{rule_name}' already active."

    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        "protocol=TCP",
        f"localport={SSH_TARGET_PORT}",
        f"remoteip={ip}"
    ]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        output = (res.stdout or "") + (res.stderr or "")

        if res.returncode == 0 or "Ok." in output:
            if check_rule_exists(ip):
                logging.info("Windows Firewall rule successfully applied: %s", rule_name)
                return True, f"Windows Defender Firewall rule '{rule_name}' confirmed active."
            return False, "Firewall command executed but rule verification failed."

        if "requires elevation" in output.lower():
            err = "Firewall modification requires Administrator elevation. Run agent as Administrator."
            logging.error(err)
            return False, err

        return False, f"Firewall command failed: {output.strip()}"

    except Exception as exc:
        logging.exception("Error applying Windows Firewall rule")
        return False, str(exc)


def remove_firewall_rule(ip: str) -> tuple[bool, str]:
    rule_name = get_rule_name(ip)

    if not check_rule_exists(ip):
        return True, f"Rule '{rule_name}' is not present in Windows Firewall."

    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        logging.info("Windows Firewall rule successfully removed: %s", rule_name)
        return True, f"Rule '{rule_name}' removed."
    except Exception as exc:
        logging.exception("Error removing Windows Firewall rule")
        return False, str(exc)


def add_history(record):
    response_history.insert(0, record)
    if len(response_history) > MAX_HISTORY:
        del response_history[MAX_HISTORY:]


def expire_response(ip, record):
    # Real firewall unblock
    remove_firewall_rule(ip)

    record["status"] = "EXPIRED"
    record["expired_at"] = utc_now().isoformat()
    record["remaining_seconds"] = 0
    record["message"] = f"Block expired and removed from Windows Defender Firewall."

    add_history(record.copy())
    logging.info("Firewall block expired and removed for IP: %s", ip)


def cleanup_expired():
    now = time.time()

    with registry_lock:
        expired_ips = [
            ip
            for ip, record in active_responses.items()
            if record["expires_epoch"] <= now
        ]

        for ip in expired_ips:
            record = active_responses.pop(ip)
            expire_response(ip, record)


# =========================================================
# EXPIRATION WORKER
# =========================================================

def expiration_worker():
    while True:
        try:
            cleanup_expired()
        except Exception:
            logging.exception("Expiration worker error")

        time.sleep(CLEANUP_INTERVAL_SECONDS)


threading.Thread(
    target=expiration_worker,
    daemon=True,
    name="response-expiration-worker"
).start()


# =========================================================
# ENDPOINTS
# =========================================================

@app.get("/")
def root():
    return {
        "service": "SSH Sentinel Response Agent",
        "version": "2.0.0",
        "status": "RUNNING",
        "response_mode": "LIVE_FIREWALL"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "response_mode": "LIVE_FIREWALL",
        "timestamp": utc_now().isoformat()
    }


@app.post("/block-ip")
def block_ip(
    request: ResponseRequest,
    x_api_key: str = Header(default="")
):
    authenticate(x_api_key)

    ip = validate_ip(request.ip)
    duration = min(request.duration_minutes, MAX_DURATION_MINUTES)

    now_epoch = time.time()
    expires_epoch = now_epoch + duration * 60

    # Enforce real Windows Defender Firewall block rule
    enforced, message = apply_firewall_rule(ip)

    record = {
        "ip": ip,
        "requested_at": utc_now().isoformat(),
        "expires_at": datetime.fromtimestamp(
            expires_epoch, timezone.utc
        ).isoformat(),
        "expires_epoch": expires_epoch,
        "duration_minutes": duration,
        "remaining_seconds": duration * 60,
        "status": "ACTIVE" if enforced else "FAILED",
        "mode": "LIVE_FIREWALL",
        "enforced": enforced,
        "rule_name": get_rule_name(ip),
        "message": message
    }

    with registry_lock:
        previous = active_responses.get(ip)
        if previous:
            previous["status"] = "SUPERSEDED"
            previous["superseded_at"] = utc_now().isoformat()
            add_history(previous.copy())

        active_responses[ip] = record

    logging.info("Firewall response enforced: ip=%s duration=%s min success=%s", ip, duration, enforced)

    return {
        "success": enforced,
        "ip": ip,
        "status": "ACTIVE" if enforced else "FAILED",
        "mode": "LIVE_FIREWALL",
        "duration_minutes": duration,
        "expires_at": record["expires_at"],
        "rule_name": get_rule_name(ip),
        "message": message
    }


@app.get("/responses")
def get_responses(
    x_api_key: str = Header(default="")
):
    authenticate(x_api_key)
    cleanup_expired()

    now = time.time()

    with registry_lock:
        active = []
        for record in active_responses.values():
            copy_record = record.copy()
            copy_record["remaining_seconds"] = max(
                0,
                int(copy_record["expires_epoch"] - now)
            )
            copy_record.pop("expires_epoch", None)
            active.append(copy_record)

        return {
            "mode": "LIVE_FIREWALL",
            "active_responses": active,
            "count": len(active),
            "history": response_history[:100]
        }


@app.get("/responses/history")
def get_response_history(
    x_api_key: str = Header(default="")
):
    authenticate(x_api_key)
    cleanup_expired()

    with registry_lock:
        return {
            "mode": "LIVE_FIREWALL",
            "count": len(response_history),
            "records": response_history[:100]
        }


@app.get("/debug/protected")
def debug_protected():
    return {
        "protected_ips": list(get_local_protected_ips()),
        "allow_gw": os.getenv("ALLOW_GATEWAY_BLOCK"),
        "env_file": str(ENV_FILE),
        "env_file_exists": ENV_FILE.exists()
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("agent:app", host="127.0.0.1", port=9000, reload=True)

