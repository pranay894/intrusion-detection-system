# SSH Sentinel frontend

## Live-only workflow
- The dashboard, incident lists, timeline, and top-target widgets display live SSH monitoring data only.
- Standard incidents use the backend default `origin=LIVE`.
- Distributed incidents use the backend default `origin=LIVE` (`simulation_id IS NULL`).
- Dashboard KPIs are calculated by the backend from live standard and live distributed incidents only.
- The Responses page displays response-history records from `/api/incidents/responses` and refreshes automatically.
- HIGH-severity, unresolved incidents expose a safe simulated-response control in incident details.
- Simulated responses only create audit records; they do not lock real SSH accounts.

## Run locally
1. Start the FastAPI backend at `http://127.0.0.1:8001`.
2. Copy `.env.example` to `.env` if you need to override the API URL.
3. Run `npm install` (or `npm ci` when using the lockfile), then `npm run dev`.

## Backend integration
- API base defaults to `http://127.0.0.1:8001`.
- `/api/incidents/` must default to live standard incidents.
- `/api/incidents/distributed` must default to live distributed incidents.
- `/api/dashboard/summary` must aggregate only live incidents.
- Timeline and top targets read the configured live Splunk index.
