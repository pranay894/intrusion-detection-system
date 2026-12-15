import json
import ipaddress
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
import ssl

from app.config import (
    SSH_SENTINEL_AGENT_URL,
    SSH_SENTINEL_AGENT_API_KEY,
    ACCOUNT_LOCK_DURATION_MINUTES,
    PROJECT_ROOT,
)


def _build_ssl_context():
    """Use the project agent certificate when present, otherwise system trust."""
    cert_path = PROJECT_ROOT / "certs" / "agent.crt"

    if cert_path.exists():
        return ssl.create_default_context(cafile=str(cert_path))

    return ssl.create_default_context()


def request_ip_block(ip: str, duration_minutes: int = None):
    """Send an authenticated block request to the SSH Sentinel Agent."""

    if not SSH_SENTINEL_AGENT_API_KEY:
        return {
            "success": False,
            "error": "Agent API key is missing",
        }

    if not SSH_SENTINEL_AGENT_URL:
        return {
            "success": False,
            "error": "Agent URL is missing",
        }

    try:
        validated_ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {
            "success": False,
            "error": f"Invalid IP address: {ip}",
        }

    if duration_minutes is None:
        duration_minutes = int(ACCOUNT_LOCK_DURATION_MINUTES)
    duration_minutes = max(int(duration_minutes), 1)

    payload = {
        "ip": validated_ip,
        "duration_minutes": duration_minutes,
    }

    request = Request(
        f"{SSH_SENTINEL_AGENT_URL.rstrip('/')}/block-ip",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": SSH_SENTINEL_AGENT_API_KEY,
        },
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=15,
            context=_build_ssl_context(),
        ) as response:

            response_body = response.read().decode("utf-8")

            try:
                result = json.loads(response_body)
            except json.JSONDecodeError:
                result = {"raw_response": response_body}

            return {
                "success": True,
                "ip": validated_ip,
                "duration_minutes": duration_minutes,
                "result": result,
            }

    except HTTPError as error:
        try:
            error_body = error.read().decode("utf-8")
        except Exception:
            error_body = "Unable to read error response"

        return {
            "success": False,
            "ip": validated_ip,
            "status_code": error.code,
            "error": error_body,
        }

    except (URLError, TimeoutError, OSError, ssl.SSLError) as error:
        return {
            "success": False,
            "ip": validated_ip,
            "error": str(error),
        }

    except Exception as error:
        return {
            "success": False,
            "ip": validated_ip,
            "error": f"Unexpected error: {str(error)}",
        }