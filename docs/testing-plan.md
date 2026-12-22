# Testing plan

## Principles

- Unit tests never require a database, network or live Ubuntu/Wazuh.
- PostgreSQL integration tests require `TEST_DATABASE_URL` whose database
  name ends in `_test` (guarded; refuses superuser), run inside rolled-back
  outer transactions, and apply Alembic migrations automatically.
- Wazuh/SSH/firewall behaviour is always mocked (`httpx.MockTransport`,
  fake Paramiko clients, fake firewall clients). The suite never performs a
  real firewall change.
- Frontend is verified with ESLint, `tsc --noEmit` and the production build.

## Running

```powershell
# Unit-only (DB tests skip):
.\.venv\Scripts\python.exe -m pytest -q

# Full suite against the disposable test database:
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<pw>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q

# Frontend:
cd frontend; npm run lint; npm run typecheck; npm run build
```

## Coverage by phase

| Area | File | Highlights |
|---|---|---|
| Foundation/health | `test_foundation.py`, `test_health.py` | App wiring, safe health payloads |
| Database schema (Phase 2) | `test_database_schema.py` | Tables/constraints/defaults vs models, IPv4/IPv6 storage |
| Auth/RBAC/security (Phase 3) | `test_auth_rbac.py`, `test_security.py` | Login, tokens, password/password-change flows, permission matrix, audit |
| Wazuh clients (Phase 4) | `test_wazuh_clients.py` | Manager auth/refresh, Indexer DSL restriction, TLS error mapping, normalization |
| Wazuh API/sync (Phase 4) | `test_wazuh_api.py` | RBAC, filters, dedupe/triage preservation, per-batch failure semantics, 409 overlap |
| Ingestion (Phase 5) | `test_alert_ingestion.py` | Suricata/Nginx mapping, fingerprint fallback, validators, scheduler, stats persistence, local alert APIs |
| Incidents (Phase 6) | `test_incidents.py` | CRUD/list/statistics, lifecycle + summary rule, association/removal, assignment validation, notes/timeline, RBAC |
| Policy engine (Phase 7) | `test_policies.py` | Condition validation, matcher, priority/conflict/exclusions, protected IPs, thresholds/cooldown, approval flow, CRUD/versioning, auto-evaluation |
| Firewall SSH (Phase 8) | `test_firewall.py` | Fake Paramiko (auth/host-key/timeout categories, fixed command), dry-run vs verified execution, duplicates, protected/invalid targets, disabled mode, RBAC/audit |
| Response engine (Phase 9) | `test_response_engine.py` | Mode default dry-run, AUTO_BLOCK gating (env dry-run, policy approval), approval/reject execution, verification failure, expiration sweep + backoff/retry, config RBAC, ingestion-triggered auto-block |

## Manual/live checks (not in CI)

- Wazuh/Indexer connectivity + sync: see `docs/wazuh-integration.md`
  (tunnel or regenerated certificates; never disable TLS verification).
- Firewall helper: read-only `status` via the backend health endpoint with
  dry-run on; any live block requires both dry-run switches deliberately
  off plus helper allowlisting — see `docs/ubuntu-firewall-integration.md`.
- Consolidated verification summary: `docs/project-summary.md`.
