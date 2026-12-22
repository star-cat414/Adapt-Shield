# Phase 16 — Verification report

Status: **implemented, tested, and safety-verified in a disabled-by-default configuration.**
Companions: `docs/phase-16-gap-analysis.md`, `docs/phase-16-implementation-plan.md`,
`docs/final-workflow-compliance.md`.

## 1. Scope delivered

Phase 16 filled the five gaps identified in Step 1 without rebuilding delivered features:

| Gap found in Step 1 | Phase 16 result |
| --- | --- |
| VirusTotal IP reputation missing | Backend client, cache, decision service, policy-evaluation enrichment |
| Whitelist missing | IP/CIDR model, service, RBAC API, suppression in the policy engine |
| Telegram missing | Optional Bot API channel with delivery audit, wired to response/incident events |
| Automatic incident correlation missing | Deterministic, opt-in correlation service wired to ingestion |
| Response dashboard partial | New fields, manual block/unblock controls, detail + audit page |

Shuffle SOAR: **not installed and not replaced silently.** The existing FastAPI components remain
the orchestrator. See `docs/final-workflow-compliance.md`.

## 2. Behaviour

### 2.1 VirusTotal

- `GET {VIRUSTOTAL_API_URL}/ip_addresses/{ip}` with the key in the `x-apikey` header.
- TLS verification is on; the base URL must be HTTPS in production.
- `malicious_count` is parsed from `data.attributes.last_analysis_stats.malicious` and must be a
  non-negative integer.
- Decision rules (threshold configurable, default **3**):
  - `count >= threshold` → `malicious`, `eligible_for_review=True`
  - `count < threshold` → `low_risk`, `eligible_for_review=False`
  - disabled / timeout / 401 / 403 / 404 / 429 / 5xx / malformed → `unknown`,
    `manual_review=True`, `eligible_for_review=False`
- An error or unknown verdict is **never** malicious and never triggers a block.
- Cache key is the normalized IP; TTL is configurable. Error verdicts are cached briefly.
- The lookup runs only when a policy actually matched, so enabling VT does not burn quota on
  unrelated ingested alerts.
- Whitelist matching runs **before** VT; a whitelist hit skips the external call entirely.
- No network call is made while `VIRUSTOTAL_ENABLED=false` (default).

### 2.2 Whitelist

- Exact IP and CIDR entries, reason, active flag, optional expiry, creator, timestamps.
- `match_ip()` ignores malformed/expired/inactive rows.
- A match forces the policy decision to `ignore`, records `whitelist` and
  `virustotal.source="skipped_whitelist"` in evaluation details, and **cannot** authorize or
  escalate an action.
- Mutations require `whitelist:manage` (Administrator); reads require `whitelist:read`
  (all roles). Every mutation is audited.
- Deactivation is soft (`is_active=false`) so history is retained.

### 2.3 Telegram

- Bot API `sendMessage`, backend-only token, bounded timeout/retries, TLS verification on.
- Disabled by default and a clean no-op with no request when unconfigured.
- Delivery attempts are recorded in `notification_deliveries` (channel, dedupe key, status, safe
  error class, timestamp). **No token or chat id is stored or returned.**
- Wired to response events (`approval_required`, `approved`, `rejected`, `executed`, `failed`,
  `expired`) and incident creation. Failures never break the originating workflow.
- The response DTO exposes only a safe `telegram_status` string.

### 2.4 Automatic incident correlation

- Disabled by default (`INCIDENT_AUTO_CORRELATION_ENABLED=false`).
- Deterministic criteria: source IP + rule ID + time window + minimum alert count + rule-level
  threshold (all configurable).
- Preserves every alert; links many alerts to one incident; never deletes or mutates alerts.
- Reuses an open incident with the same correlation key to avoid duplicates.
- Records rationale in `incidents.correlation_reason`, `correlation_metadata` (criteria, alert
  IDs, window) and an audit event.
- **Never** creates or executes a firewall/response action. A test asserts zero response actions
  are created by correlation.

### 2.5 Response API and dashboard

Enriched read contract (`GET /api/response/actions/{id}` and list items) now includes:
incident number, detection source, rule ID, severity, VirusTotal object, whitelist object,
Telegram status, approval fields, execution result and block expiry. Existing fields are
unchanged.

New endpoints:

- `GET /api/response/actions/{id}/audit` — audit timeline for one response action.
- `POST /api/response/manual-block` — gated block request (whitelist/protected/duplicate checks;
  dry-run aware).
- `POST /api/response/manual-unblock` — gated unblock request.
- `GET/POST /api/whitelist`, `PATCH/DELETE /api/whitelist/{id}` — whitelist management.

UI:

- Response page: enriched rows (incident/context, VT count/reputation, whitelist, Telegram,
  expiry) and a permission-gated manual block/unblock panel.
- Response history: full required columns plus a per-action detail link.
- New `/response-history/[id]` page: all context, approval, execution result, block expiry,
  Telegram status and the audit timeline.
- All mutations still pass through the CSRF/same-origin BFF allowlist and are authorized by
  FastAPI, not by UI visibility.

## 3. Files added or changed

### Backend

- `backend/app/core/config.py` — VT, Telegram, correlation settings and validators.
- `backend/.env.example` — documented disabled-by-default variables.
- `backend/app/models/ip_reputation.py` *(new)*
- `backend/app/models/ip_whitelist.py` *(new)*
- `backend/app/models/notification_delivery.py` *(new)*
- `backend/app/models/incident.py` — correlation columns/index.
- `backend/app/models/__init__.py` — model registration.
- `backend/alembic/versions/e2b4c6d8f901_phase_16_final_workflow.py` *(new)*
- `backend/app/integrations/virustotal/{__init__,client,exceptions}.py` *(new)*
- `backend/app/integrations/telegram/{__init__,client,exceptions}.py` *(new)*
- `backend/app/services/virustotal_service.py` *(new)*
- `backend/app/services/whitelist_service.py` *(new)*
- `backend/app/services/correlation_service.py` *(new)*
- `backend/app/services/notification_service.py` — Telegram delivery + status.
- `backend/app/services/policy_engine/evaluator.py` — whitelist/VT enrichment; no cooldown
  consumption on a whitelisted ignore.
- `backend/app/services/alert_ingestion/ingestion_service.py` — opt-in correlation hook.
- `backend/app/services/response_engine/engine.py` — enriched read + audit.
- `backend/app/services/investigation_service.py` — updated read call.
- `backend/app/schemas/response.py` — enrichment contracts.
- `backend/app/schemas/whitelist.py` *(new)*
- `backend/app/core/permissions.py` — `whitelist:read`, `whitelist:manage`.
- `backend/app/api/routes/whitelist.py` *(new)*
- `backend/app/api/routes/response.py` — manual block/unblock, audit.
- `backend/app/api/router.py` — whitelist router.
- `backend/tests/test_phase16.py` *(new)*
- `backend/tests/test_database_schema.py` — expected tables updated.

### Frontend

- `frontend/src/types/index.ts`
- `frontend/src/services/dashboard.ts`
- `frontend/src/lib/response-proxy.ts`
- `frontend/src/components/response-panels.tsx`
- `frontend/src/app/(dashboard)/response/page.tsx`
- `frontend/src/app/(dashboard)/response-history/page.tsx`
- `frontend/src/app/(dashboard)/response-history/[id]/page.tsx` *(new)*

### Documentation

- `docs/phase-16-gap-analysis.md`
- `docs/phase-16-implementation-plan.md`
- `docs/phase-16-verification-report.md` (this file)
- `docs/final-workflow-compliance.md`

## 4. Database changes

Migration `e2b4c6d8f901` (down revision `d4a6b8c3e5f7`), additive only:

- new `ip_reputation_cache` (unique IP, counts, reputation, verdict, source, raw stats, error
  class, checked/expiry timestamps);
- new `ip_whitelist` (unique value, kind, reason, active, expiry, creator);
- new `notification_deliveries` (channel, dedupe key, status, safe error class, timestamps);
- new nullable `incidents.correlation_key`, `correlation_reason`, `correlation_metadata` and
  non-null `auto_created` with a server default, plus `ix_incidents_correlation_key`.

No rows are dropped or rewritten. Downgrade removes only the Phase 16 objects/columns.

Applied to the disposable test DB during tests and to the development DB. Both report
`e2b4c6d8f901 (head)`.

## 5. Test and build results

Executed, not assumed:

- Backend unit + PostgreSQL integration suite with `TEST_DATABASE_URL` pointing at
  `automated_incident_response_test`:
  **225 passed, 0 failed** (1 third-party `StarletteDeprecationWarning`).
- New `tests/test_phase16.py`: 36 tests (28 unit, 8 DB-backed), covering:
  - VT threshold boundaries 0/1/2/3/4/10, configurable threshold, disabled → unknown;
  - VT client success parse, 401/403/429/404/5xx, timeout, malformed body, negative counts;
  - VT service cache reuse and error → unknown/manual-review;
  - whitelist exact/CIDR/expired/inactive/non-match, normalization validation, role mapping;
  - whitelist suppression of a matching policy decision;
  - Telegram disabled no-op, success, 401/429/5xx;
  - correlation disabled default, minimum alert count, different source IPs not merged,
    grouping + duplicate reuse + no response action created.
- Frontend `npm run lint` — passed.
- Frontend `npm run typecheck` — passed.
- Frontend `npm run build` — passed; `/response-history/[id]` and `/whitelist` routes built.

Existing coverage still applies to severity thresholds, approval/rejection state transitions,
dry-run response behaviour, firewall protected/duplicate checks, manual firewall operations,
notification failure isolation and RBAC.

## 6. Security verification

| Invariant | Result |
| --- | --- |
| Response mode | `dry_run` (AUTO_BLOCK was briefly enabled in the **development** response config at explicit user request, then **restored to `dry_run`** per the final Phase 16 instruction; currently off). |
| AUTO_BLOCK cannot execute | Yes — mode is `dry_run` and `execution_gate` returns "backend dry-run is enabled"; no real firewall path. |
| Firewall probing/dry-run | `UBUNTU_FIREWALL_ENABLED=true` (status probing via restricted helper, verified reachable/active), `UBUNTU_FIREWALL_DRY_RUN=true` and helper dry-run on. |
| Wazuh sync | `WAZUH_SYNC_ENABLED=false` (restored safe default). SSH tunnel to Ubuntu is up; Manager/Indexer reachable through it; ingestion is manual. |
| VirusTotal / Telegram | **Live-enabled** with owner-supplied credentials in backend `.env` only; VT lookups and one Telegram test delivery verified (`sent`). |
| Automatic correlation | Enabled in development `.env`; no external dependency and no firewall side effect. |
| Tests are hermetic | `tests/conftest.py` pins integration toggles off so a developer's `.env` cannot change test outcomes. |
| TLS verification | On for VT, Telegram and Wazuh settings |
| Secrets server-side only | `SecretStr`; no key/token in DTOs, logs or DB delivery rows |
| Protected-IP + whitelist checks before block | Yes; whitelist checked before VT and in manual block |
| No arbitrary SSH/sudo | Unchanged; restricted helper only |
| No destructive DB operations | Additive migration only |
| No live external calls in tests | MockTransport; disabled paths return without requests |
| Shuffle/SOAR not installed | Yes; native FastAPI orchestration retained |

## 7. Limitations and actual integration status

- **VirusTotal:** **live-enabled and verified** with the owner-supplied key (backend `.env` only;
  real lookups succeeded and are cached 24 h; threshold 3). Results remain advisory only.
- **Telegram:** **live-enabled and verified** with the owner-supplied bot token/chat id (backend
  `.env` only; one audited test delivery recorded `sent`).
- **Automatic correlation:** enabled in the development `.env`. It runs opportunistically after
  ingestion; there is no scheduled background job and it never triggers a firewall action.
- **Wazuh scheduled sync:** **off** (`WAZUH_SYNC_ENABLED=false`, safe default restored). The SSH
  tunnel to Ubuntu is up and Manager/Indexer are reachable through it; ingestion is manual.
- **AUTO_BLOCK:** currently **off** — `dry_run` was restored after a brief user-requested enablement.
  Real execution remains impossible (dry-run in backend and helper).
- **Shuffle SOAR:** absent. FastAPI is the orchestrator. This is an architectural difference from
  a Shuffle-based design, not a silent substitution.
- **Firewall execution:** remains dry-run/gated. No real UFW block or unblock was performed.
- **Whitelist UI:** management page added at `/whitelist` (list, create, deactivate/reactivate),
  backed by the RBAC API at `/api/whitelist`.
- **End-to-end live demonstration:** not performed in this session. Prior lab work demonstrated
  web-probe detection/ingestion; scan/SSH-failure detection remained environment-dependent.
- Phase 14 credentials used in earlier sessions should still be rotated before an external demo.
