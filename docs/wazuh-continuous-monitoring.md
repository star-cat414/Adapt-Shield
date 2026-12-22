# Continuous Wazuh monitoring & scheduled synchronization

## How it works
The in-process scheduler (`backend/app/services/wazuh_scheduler.py`) calls
the existing `run_ingestion` path on an interval. It is **off by default**:
scheduled sync starts only if `WAZUH_SYNC_ENABLED=true` at backend boot, or
when an admin/operator starts it at runtime (below). A PostgreSQL advisory
lock (`pg_try_advisory_lock`) ensures only one process schedules when
multiple Uvicorn workers run; `run_ingestion`'s own lock prevents
overlapping runs (`ConflictError` → neutral skip).

Before each run the scheduler TCP-probes the configured Manager/Indexer
endpoints (normally the SSH tunnel's local ports). Tunnel/API failures are
recorded (`tunnel_unavailable` / Wazuh error category), retried with
bounded exponential backoff (`WAZUH_SYNC_RETRY_BASE_SECONDS` →
`WAZUH_SYNC_RETRY_MAX_SECONDS`, reset on success), and never crash the API.
Last-run/success/error/next-run state plus the persisted ingestion status
are exposed at `GET /api/wazuh/sync/status` and on the Wazuh page.

## Start the SSH tunnel (required)
Wazuh APIs are never exposed publicly; they are reached only through an
SSH tunnel from Windows to Ubuntu. In a visible PowerShell terminal:

```powershell
ssh -N -L 55000:127.0.0.1:55000 -L 9200:127.0.0.1:9200 hennel@192.168.1.9
```

(enter the Ubuntu account password when prompted; leave the window open).
Check first that the local ports are free:
`Get-NetTCPConnection -LocalPort 55000,9200 -State Listen` (no output = free).

Verify tunnel + APIs (TLS verification stays ON via `WAZUH_CA_BUNDLE`):
sign in to the SOC → **Wazuh** page → health cards and the
"Continuous synchronization" panel should show both tunnel ports open.
Backend logs also record each scheduled outcome.

## Controlling synchronization
- **UI:** Wazuh page → Continuous synchronization → Start / Stop / Run once
  (requires `wazuh:sync`; viewer/analyst see status only where permitted).
- **API:** `POST /api/wazuh/sync/start|stop|run-once`,
  `GET /api/wazuh/sync/status` (see `docs/api-documentation.md`).
- **Boot default:** set `WAZUH_SYNC_ENABLED=true` in `backend/.env` and
  restart the backend (maintenance window; revert to `false` afterwards if
  you only want manual/runtime control). Runtime starts are process-local
  and revert to the env default on restart.

## Configuration (`backend/.env`)
```
WAZUH_SYNC_ENABLED=false
WAZUH_SYNC_INTERVAL_SECONDS=300
WAZUH_SYNC_LOOKBACK_MINUTES=60
WAZUH_SYNC_RETRY_BASE_SECONDS=30
WAZUH_SYNC_RETRY_MAX_SECONDS=900
WAZUH_SYNC_TUNNEL_PROBE_TIMEOUT_SECONDS=2
```
Plus the existing Manager/Indexer URLs, credentials (backend-only),
`WAZUH_SSL_VERIFY=true` and `WAZUH_CA_BUNDLE`.

## Troubleshooting
- Status shows tunnel ports closed → tunnel process died; restart it
  (idle SSH transports can drop — the OpenSSH command above reconnects by
  restarting; keep the terminal open).
- `server_error` failures → Indexer returned 503 (observed transiently);
  backoff retries automatically within the configured bounds.
- `already_running` → another run (manual/scheduled) holds the ingestion
  lock; the cycle is skipped, not failed.
- Alerts not appearing → check lookback window and that
  `wazuh-alerts-*` is searchable (Wazuh page health cards).

## Safety invariants
Single scheduler instance (advisory lock), deduplication unchanged
(alerts are never deleted/overwritten), no firewall operations from sync,
TLS verification never disabled, credentials never leave the backend.
