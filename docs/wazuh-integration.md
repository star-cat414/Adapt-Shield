# Wazuh integration (Phase 4)

Phase 4 connects the Windows FastAPI control plane to the Ubuntu Server Wazuh deployment
through the **Manager API** (port `55000`) and the **Indexer/OpenSearch API** (port `9200`).
It provides authenticated, read-only monitoring and a controlled alert-synchronization job.

> **Honesty note:** this phase was implemented and verified with mocked Wazuh APIs and a
> disposable PostgreSQL database. It has **not** been validated against a live Wazuh
> deployment from this repository. Do not treat the UI as "live" until you have completed
> the connectivity checks below against your own Ubuntu host and configured credentials.

## Scope

Delivered:

- Backend-only Manager and Indexer clients with TLS verification, bounded retries and safe
  error categories.
- Health, manager, agent, alert-search and alert-detail endpoints.
- Normalized alert synchronization into the existing Phase 2 `alerts` table, preserving the
  original Wazuh JSON in `raw_alert` and deduplicating on `wazuh_alert_id`.
- Authenticated/rbac-protected routes and a read-only Next.js monitoring page.
- An opt-in, single-process background synchronization scheduler.

Explicitly **not** delivered in Phase 4:

- Active response, alert acknowledgement sent back to Wazuh, or any Manager write endpoint.
- IP blocking, SSH/firewall execution, policy engine, automated response or reports.
- Multi-worker/distributed scheduling, Redis, Celery or Docker.
- Direct browser access to Wazuh. The Next.js app only calls FastAPI.

## Trust boundary

```text
Browser ──HTTPS/BFF──► Next.js (Windows) ──HTTP with JWT──► FastAPI (Windows)
                                                              │
                                  Basic/Bearer auth over HTTPS│
                                    ┌─────────────────────────┴───────────────┐
                                    ▼                                         ▼
                        Wazuh Manager API :55000                 Wazuh Indexer API :9200
                        (Ubuntu Server)                          (Ubuntu Server)
                                                              │
                                                    PostgreSQL (Windows)
```

Only FastAPI holds Wazuh credentials. No credentials, URLs, tokens or raw upstream error
bodies are returned to the browser or written to logs.

## Configuration

All settings live in `backend/.env` (see `backend/.env.example`). Empty URLs disable the
integration while the rest of the control plane keeps running.

| Variable | Default | Notes |
|---|---|---|
| `WAZUH_MANAGER_URL` | *(empty)* | Absolute origin, e.g. `https://192.168.56.10:55000`. No path/query. |
| `WAZUH_MANAGER_USERNAME` | *(empty)* | Required when the Manager URL is set. |
| `WAZUH_MANAGER_PASSWORD` | *(empty)* | Required when the Manager URL is set. Never logged. |
| `WAZUH_INDEXER_URL` | *(empty)* | Absolute origin, e.g. `https://192.168.56.10:9200`. |
| `WAZUH_INDEXER_USERNAME` | *(empty)* | Required when the Indexer URL is set. |
| `WAZUH_INDEXER_PASSWORD` | *(empty)* | Required when the Indexer URL is set. Never logged. |
| `WAZUH_INDEXER_ALERTS_INDEX` | `wazuh-alerts-*` | Must match `wazuh-alerts[a-z0-9._-]*\*?`. Restricted on purpose. |
| `WAZUH_SSL_VERIFY` | `true` | Must remain `true` in production. |
| `WAZUH_CA_BUNDLE` | *(empty)* | Optional absolute path to a PEM CA file trusted for Wazuh. |
| `WAZUH_CONNECT_TIMEOUT` | `10` | Seconds, 1–120. |
| `WAZUH_READ_TIMEOUT` | `30` | Seconds, 1–300. |
| `WAZUH_MAX_ALERTS_PER_SYNC` | `1000` | Hard cap per synchronization run, 1–10000. |
| `WAZUH_SYNC_PAGE_SIZE` | `200` | Indexer page size, 1–500. |
| `WAZUH_SYNC_LOOKBACK_MINUTES` | `60` | Default lookback when no window is supplied. |
| `WAZUH_SYNC_MAX_WINDOW_HOURS` | `24` | Maximum alert time window, 1–168. |
| `WAZUH_SYNC_INTERVAL_SECONDS` | `300` | Background scheduler interval, 30–86400. |
| `WAZUH_SYNC_ENABLED` | `false` | Opt-in background synchronization. |

Startup validation fails closed if:

- a Wazuh URL is set without its username/password pair;
- a Wazuh URL is not an absolute `http(s)` origin;
- the alert index pattern is not a restricted `wazuh-alerts…` pattern;
- `WAZUH_CA_BUNDLE` does not point to an existing file;
- in `production`: TLS verification is disabled, or a Wazuh URL is not `https`.

Credential fields use `SecretStr`; they never appear in API responses, logs or audit details.

## TLS and certificate trust on Windows

Certificates are verified by default. **Never** solve a TLS problem by setting
`WAZUH_SSL_VERIFY=false`; the application rejects that in production.

Wazuh commonly presents a self-signed certificate (or a certificate issued by a private CA).
Trust it in one of two ways:

1. **Install the Wazuh CA into the Windows trust store** used by the FastAPI process, or
2. **Point the backend at a PEM bundle** containing the issuing CA/server certificates:

   ```powershell
   # Copy the Wazuh CA/certificate from the Ubuntu host (example path).
   scp air@192.168.56.10:/var/ossec/etc/sslmanager.cert C:\air-certs\wazuh-ca.pem
   ```

   Then in `backend/.env`:

   ```dotenv
   WAZUH_CA_BUNDLE=C:\air-certs\wazuh-ca.pem
   ```

   The file must exist at startup or configuration validation fails.

### Default certificates only cover loopback

The stock Wazuh deployment ships sample certificates that are **not** valid for the VM's LAN
IP address:

| Service | Subject CN | SAN |
| --- | --- | --- |
| Manager API (55000) | `wazuh.com` | `DNS:localhost` |
| Indexer API (9200) | `wazuh-indexer` | `IP:127.0.0.1` |

Trusting the certificate is not enough: connecting to `https://192.168.x.x:...` fails hostname
verification because no SAN matches that address. Choose one of:

- **Regenerate the Wazuh certificates** with the VM's IP address and hostname in the SANs,
  then redistribute them and restart the services. This is permanent but more invasive.
- **Reach Wazuh through loopback** with an SSH tunnel, keeping `localhost` / `127.0.0.1`
  URLs:

  ```powershell
  ssh -N -L 55000:127.0.0.1:55000 -L 9200:127.0.0.1:9200 user@192.168.56.10
  ```

  ```dotenv
  WAZUH_MANAGER_URL=https://localhost:55000
  WAZUH_INDEXER_URL=https://127.0.0.1:9200
  WAZUH_CA_BUNDLE=C:\air-certs\wazuh-ca.pem
  ```

  The tunnel does not modify Ubuntu and lets you keep the Indexer bound to loopback. Build
  `wazuh-ca.pem` by concatenating both servers' self-signed certificate PEM blocks.

If the certificate's subject/SAN does not match the host you connect to, connect using a
name that does. Do not disable verification to work around a hostname mismatch.

## Windows → Ubuntu connectivity checks (safe, read-only)

Run these from Windows **before** claiming live integration. They only test reachability and
TLS; they do not modify the Ubuntu host.

```powershell
# 1. Basic TCP reachability to the Wazuh ports.
Test-NetConnection 192.168.56.10 -Port 55000
Test-NetConnection 192.168.56.10 -Port 9200

# 2. TLS handshake and certificate chain (shows the presented certificate).
#    Use the same hostname the backend will connect to.
curl.exe -v --cacert C:\air-certs\wazuh-ca.pem https://192.168.56.10:55000/

# 3. Manager authentication smoke test (never echo the password to logs/history).
#    Replace placeholders interactively; do not save this command with a real password.
$u = Read-Host "Wazuh API user"
$p = Read-Host "Wazuh API password" -AsSecureString
try {
  $token = (Invoke-RestMethod -Method Post -Uri "https://192.168.56.10:55000/security/user/authenticate" `
    -Credential ([pscredential]::new($u, $p)) -SkipCertificateCheck).data.token
  Invoke-RestMethod -Method Get -Uri "https://192.168.56.10:55000/manager/info" `
    -Headers @{ Authorization = "Bearer $token" } -SkipCertificateCheck |
    ConvertTo-Json -Depth 5
} finally { Remove-Variable p -ErrorAction SilentlyContinue }
```

Notes:

- `-SkipCertificateCheck` above is only for a manual diagnostic. The backend itself always
  verifies certificates unless `WAZUH_SSL_VERIFY=false`, which production rejects.
- If `Test-NetConnection` fails, check the Ubuntu firewall/`ufw` rules and that the services
  are listening. Do not disable the firewall to "test".
- If the TLS handshake fails but TCP connects, fix certificate trust/hostname, not
  verification.

## API endpoints and permissions

All routes are under the API prefix (`/api` by default) and require authentication.

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/api/integrations/wazuh/health` | `wazuh:read` | Live Manager + Indexer probe, index availability, last-sync state |
| GET | `/api/integrations/wazuh/manager` | `wazuh:read` | Manager info (version, hostname, cluster enabled) |
| GET | `/api/integrations/wazuh/agents` | `wazuh:read` | Paginated agent list with optional `status`/`search` |
| GET | `/api/integrations/wazuh/agents/{agent_id}` | `wazuh:read` | One numeric agent ID |
| GET | `/api/integrations/wazuh/alerts` | `wazuh:read` | Alert search over the configured index pattern |
| GET | `/api/integrations/wazuh/alerts/{alert_id}` | `wazuh:read` | One alert including its original JSON |
| POST | `/api/integrations/wazuh/sync` | `wazuh:sync` | Insert new normalized alerts into PostgreSQL |

Role grants (see `backend/app/core/permissions.py`):

| Role | `wazuh:read` | `wazuh:sync` |
|---|---|---|
| Administrator | ✅ | ✅ |
| Analyst | ✅ | ❌ |
| Operator | ✅ | ✅ |
| Viewer (legacy) | ✅ | ❌ |

`401` = unauthenticated/invalid token. `403` = authenticated but missing permission.

### Alert search parameters

`GET /api/integrations/wazuh/alerts` accepts:

- `since`, `until`: ISO-8601 timestamps with a timezone; the window must not exceed
  `WAZUH_SYNC_MAX_WINDOW_HOURS`. Defaults to the last `WAZUH_SYNC_LOOKBACK_MINUTES`.
- `limit` (1–200), `offset` (≥0).
- `min_level` / `max_level` (0–15, Wazuh rule level).
- `agent_name` (≤128 chars), `rule_id` (1–10 digits).
- `sort`: `asc` or `desc` by `@timestamp`.

Queries are built as structured OpenSearch DSL objects against `/{alerts_index}/_search`.
Caller input is never interpolated into a query string, and the index path is restricted to
the validated `WAZUH_INDEXER_ALERTS_INDEX` pattern.

### Alert synchronization

`POST /api/integrations/wazuh/sync` body is optional:

```json
{ "lookback_minutes": 60, "max_alerts": 500 }
```

or an explicit window:

```json
{ "since": "2026-12-09T09:00:00Z", "until": "2026-12-09T10:00:00Z" }
```

Behavior:

- Fetches Indexer pages (sorted newest-first) up to `max_alerts` (capped by
  `WAZUH_MAX_ALERTS_PER_SYNC`).
- Normalizes each document; malformed documents are skipped and counted, not fatal.
- Deduplicates against existing `alerts.wazuh_alert_id`; concurrent insert races are handled
  per alert with savepoints so the rest of the batch still persists.
- Preserves the full original Wazuh document in `alerts.raw_alert` (JSONB).
- **Never deletes or overwrites** existing alerts, so analyst triage state is safe.
- Only one synchronization may run per API process at a time (`threading.Lock`); a second
  attempt returns `409 Conflict`.
- Returns statistics: `fetched`, `created`, `duplicates`, `skipped_invalid`, `pages`,
  `window_start`, `window_end`, `duration_ms`, `completed_at`.
- A successful sync writes an `wazuh.sync` audit-log entry.

The sync endpoint requires `wazuh:sync` (Administrator or Operator).

## Background synchronization

Set `WAZUH_SYNC_ENABLED=true` to schedule synchronization inside the FastAPI process. It:

- waits one interval before the first run (startup is never blocked by Wazuh);
- uses its own SQLAlchemy session and Indexer client;
- tolerates upstream failures without crashing the app;
- skips a run if another synchronization holds the lock;
- is disabled in the `testing` environment.

> **Single-process limitation:** the scheduler is in-process only. With multiple Uvicorn
> workers (or multiple app instances), each process would schedule its own run. Run a single
> worker while background sync is enabled, or move scheduling to an external job runner and
> keep `WAZUH_SYNC_ENABLED=false` here. A distributed lock is required before scaling out.

## Error categories

Upstream failures are mapped to safe categories (the client never sees raw bodies, URLs or
credentials):

| Category | Typical cause | API status |
|---|---|---|
| `not_configured` | URL/credentials not set | 503 |
| `connection_refused` | Port closed / host unreachable | 503 |
| `dns_error` | Hostname cannot be resolved | 503 |
| `timeout` | Connect/read timeout | 504 |
| `tls_error` | Certificate not trusted / hostname mismatch | 502 |
| `authentication_failed` | Bad credentials / expired token | 502 |
| `forbidden` | Credentials lack the required Wazuh permission | 502 |
| `not_found` | Missing agent or alert | 404 |
| `index_not_found` | Alert index pattern absent | 502 |
| `rate_limited` | Wazuh returned 429 (may include `Retry-After`) | 503 |
| `server_error` | Wazuh returned 5xx | 502 |
| `invalid_response` | Unexpected/malformed upstream payload | 502 |
| `invalid_request` | Local input validation failed | 422 |

Transient transport errors and `502/503/504` are retried up to three attempts with short
backoff. `401` is retried once for the Manager (token refresh). Client errors fail fast.
If PostgreSQL itself fails during sync, the transaction is rolled back and the lock released.

## Testing

Backend tests use mocked Wazuh APIs and a disposable PostgreSQL database; no live Wazuh
deployment is contacted.

```powershell
cd backend
# Unit tests for clients + normalization (no database required):
.\.venv\Scripts\python.exe -m pytest tests\test_wazuh_clients.py -q

# Full suite including DB-backed API/RBAC/sync tests:
$env:TEST_DATABASE_URL='postgresql+psycopg://air_test:<pw>@127.0.0.1:55432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q
```

The DB-backed tests apply Alembic migrations to the `_test` database, use isolated
transactions, and cover authentication, RBAC, filters, malformed-document skipping, dedupe,
raw-JSON preservation, rollback on upstream failure and concurrent-sync rejection.

## Troubleshooting

| Symptom | Check |
|---|---|
| Health shows `connection_refused` | `Test-NetConnection <host> -Port 55000/9200`; Ubuntu firewall and service status |
| Health shows `dns_error` | Use an IP the Windows host can resolve/reach, or fix DNS |
| Health shows `tls_error` | Install the CA or set `WAZUH_CA_BUNDLE`; verify hostname matches the certificate |
| Health shows `authentication_failed` | Re-check Wazuh API user/password; Manager tokens expire and are refreshed automatically |
| `index_not_found` | Confirm alerts exist and `WAZUH_INDEXER_ALERTS_INDEX` matches the real index |
| `rate_limited` | Reduce sync frequency/page size; honor `Retry-After` |
| Sync returns `409` | Another sync is already running; wait for it to finish |

## Related docs

- [Authentication and RBAC](authentication-and-rbac.md)
- [Database architecture](database-architecture.md)
- [PostgreSQL setup](database-setup.md)
- [Local development](development.md)
