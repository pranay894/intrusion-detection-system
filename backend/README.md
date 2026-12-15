# SSH Sentinel Backend — Updated Review Build

This package is based on the uploaded backend source snapshot. It is **not a copy of the newest live Windows-specific backend**, which was not fully included in the archive.

## Changes in this build

- Added a configurable FastAPI background detection scheduler.
- Scheduler is **disabled by default**; opt in with `AUTO_DETECTION_ENABLED=true`.
- Detection interval is configurable with `DETECTION_INTERVAL_SECONDS` (minimum 5 seconds).
- Detection runs off the FastAPI event loop using `asyncio.to_thread`.
- Shared non-blocking scan lock prevents overlapping manual/background scans.
- Standard duplicate incidents only request a firewall response when they newly escalate to HIGH, not on every repeated HIGH scan.
- Response-agent certificate path is relative to project root; system CA trust is used if the project certificate is absent.
- Added a regression test for one-time HIGH escalation response behavior.

## Safety defaults

- `AUTO_DETECTION_ENABLED=false` by default.
- `AUTO_RESPONSE_ENABLED=false` by default.
- No `.env`, credentials, private keys, databases, logs, virtual environment, or compiled caches are included.
- This build does not include the newer Windows firewall service shown in later chat. Review/merge those current Windows-specific files separately before replacing the live project.

## Setup

1. Use Python 3.10+ in a virtual environment.
2. Install dependencies: `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env` and fill in local credentials.
4. Run tests: `python -m pytest -q`.
5. Start API: `python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001`.
6. Manual detection remains available at `POST /api/detection/scan`.
7. To opt in to periodic detection, set `AUTO_DETECTION_ENABLED=true` and `DETECTION_INTERVAL_SECONDS=30` in `.env`, then restart.

Tests mock response calls. Do not test firewall blocking against active network devices.
