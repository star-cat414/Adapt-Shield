# Phase 16 — Implementation plan

Status: **implemented and verified** (see `docs/phase-16-verification-report.md` and
`docs/final-workflow-compliance.md`). This plan is retained as the original design record.
Companion to `docs/phase-16-gap-analysis.md`.

## Goal

Complete the final workflow with the smallest safe set of additive changes:

```
Attacker → Suricata/Nginx → Wazuh Agent → Wazuh Manager → Indexer ingest
  → severity threshold (existing policy engine)
  → whitelist check (new, suppress-only)
  → VirusTotal IP reputation (new, backend-only, opt-in)
  → malicious count ≥ threshold (default 3) → response recommendation (existing engine)
  → approval / gated firewall action (existing, dry-run default)
  → Telegram notification (new, optional)
  → dashboard (extended) → incident DB / audit log (existing + correlation)
```

Non-goal: building a SOAR product or installing Shuffle. FastAPI remains the orchestrator.

## Design principles

- **Additive only.** No rewrites of delivered ingestion/policy/response/firewall features.
- **Fail closed.** Any integration error yields "unknown / manual review", never "block".
- **Opt-in external calls.** VirusTotal and Telegram are disabled by default and make no
  outbound request unless explicitly enabled and configured.
- **Secrets backend-only.** `SecretStr` settings; never serialized to API, frontend, logs.
- **Whitelist suppresses only.** A whitelist match can only downgrade to no-action/low
  risk; it can never authorize or trigger an action.
- **Deterministic correlation.** No ML. Criteria are explicit and recorded; originals are
  preserved; no firewall side effect.
- **RBAC is enforced in FastAPI.** UI affordances are convenience only.

## Work breakdown

### 1. Configuration and environment (additive)

`backend/app/core/config.py` + `backend/.env.example`:

- VirusTotal: `VIRUSTOTAL_ENABLED=false`, `VIRUSTOTAL_API_KEY`,
  `VIRUSTOTAL_API_URL=https://www.virustotal.com/api/v3`, `VIRUSTOTAL_TIMEOUT_SECONDS`,
  `VIRUSTOTAL_MAX_ATTEMPTS`, `VIRUSTOTAL_MALICIOUS_THRESHOLD=3`,
  `VIRUSTOTAL_CACHE_TTL_SECONDS`.
- Telegram: `TELEGRAM_ENABLED=false`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`,
  `TELEGRAM_TIMEOUT_SECONDS`, `TELEGRAM_MAX_ATTEMPTS`.
- Correlation: `INCIDENT_AUTO_CORRELATION_ENABLED=false`,
  `INCIDENT_CORRELATION_WINDOW_SECONDS`, `INCIDENT_CORRELATION_MIN_ALERTS`,
  `INCIDENT_CORRELATION_SEVERITY_THRESHOLD`.
- Validators: threshold ≥ 1, TTL ≥ 0, `enabled` requires key/chat id, no `CHANGE_ME` in
  production. Credentials remain unset by default.

### 2. VirusTotal IP reputation (new)

Files:

- `backend/app/integrations/virustotal/` — client, exceptions, schemas.
- `backend/app/models/ip_reputation.py` — cached verdict rows.
- `backend/app/services/threat_intel/virustotal_service.py` — cache read/refresh + decision.
- `backend/app/models/enums.py` — reputation verdict values if needed.

Behaviour:

- `GET /api/v3/ip_addresses/{ip}` with `X-Apikey` header, HTTPS, TLS verification on.
- Parse `data.attributes.last_analysis_stats.malicious` as an `int`; reject malformed.
- Cache key = normalized IP; TTL configurable; cache stores `malicious_count`,
  `harmless_count`, `suspicious_count`, `reputation`, `verdict`, `raw_stats`,
  `fetched_at`, `expires_at`, `error_class`.
- On timeout / 429 / 401 / 5xx / malformed JSON: return `unknown`, record a safe error
  category, never raise into ingestion, and never mark malicious.
- Decision helper returns:
  - `malicious_count >= threshold` → `malicious`, `eligible_for_review=True`
  - `< threshold` → `low_risk`, `eligible_for_review=False`
  - error/unknown → `unknown`, `manual_review=True`, `eligible_for_review=False`
- No call is made when `VIRUSTOTAL_ENABLED=false`; the decision is `unknown`.

Migration: additive `ip_reputation_cache` table with a unique IP key and expiry index.
No existing rows touched.

Tests (mocked HTTP only, no live calls): counts 0, 1, 2, 3, >3; threshold boundary;
cache hit/expiry; 401/403, 429, timeout, 5xx, malformed body; disabled mode; unknown never
blocked.

### 3. Whitelist (new)

Files:

- `backend/app/models/ip_whitelist.py` — `ip_whitelist` table (IP or CIDR, reason, active,
  expires_at, created_by_id, created_at, updated_at).
- `backend/app/services/whitelist_service.py` — CRUD + `match_ip()` (exact IP or CIDR).
- `backend/app/api/routes/whitelist.py` — read/manage endpoints.
- Schemas in `backend/app/schemas/whitelist.py`.

Rules:

- New permission or reuse `POLICIES_MANAGE`/`FIREWALL_READ`? Prefer a dedicated
  `WHITELIST_MANAGE` for administrators; read via `FIREWALL_READ`/`POLICIES_READ`.
- Only `administrator` manages; analysts/operators/readers can read where appropriate.
- Match ordering: whitelist is evaluated **before** VirusTotal and block recommendation.
  A match forces `no_action`/low risk with a recorded `whitelist_reason`.
- Deleting/expiring is soft (active flag + expiry) to keep audit history.

Migration: additive only. Tests: exact IP, CIDR membership, expired entry, inactive,
non-match, RBAC, suppression never enables a block.

### 4. Telegram notification channel (new)

Extend the existing notification system rather than create a parallel one.

Files:

- `backend/app/integrations/telegram/` — bot API client (sendMessage), exceptions.
- `backend/app/services/notification_service.py` — optional Telegram delivery for
  response/incident events; record delivery status.
- Migration: additive `notification_deliveries` (channel, status, error_class,
  attempted_at) **or** a nullable JSONB `delivery` column on `notifications`. Prefer a
  small dedicated table for idempotency and auditability.

Rules:

- `TELEGRAM_ENABLED=false` → clean no-op; no token read, no request.
- Token/chat id server-side only; never returned or logged.
- Bounded retry + timeout; failure is recorded and never blocks the workflow.
- Telegram sends a concise event (incident/response/approval) — no secrets, no raw payloads
  that could contain credentials.
- The response DTO exposes only `telegram_status` (e.g. sent/disabled/failed/skipped) and a
  safe timestamp, never the token/chat id.

Tests: disabled no-op, success, timeout, non-2xx, rate limit, malformed config, secret not
in serialized output.

### 5. Automatic incident correlation (new)

Files:

- `backend/app/services/correlation_service.py`
- Wiring in `ingestion_service.py` after alerts are committed (best-effort, isolated) and/or
  in a small admin-triggered endpoint.
- Migration: reuse `incidents` + `incident_alerts`. Add additive grouping metadata (e.g.
  `correlation_key`, `correlation_reason` on `incidents`, or store rationale in
  `description`/audit). Prefer explicit columns for queryability.

Rules:

- Disabled by default (`INCIDENT_AUTO_CORRELATION_ENABLED=false`).
- Criteria: source IP + rule/category + time window + minimum alert count + severity
  threshold. Configurable, deterministic.
- Preserve all alerts; link many alerts to one incident; never delete or mutate alerts.
- Avoid duplicates: a unique correlation key (source + rule + bucket) or "open incident with
  same key" check; idempotent under retries.
- Record grouping rationale (criteria, matched alert IDs/count, window, key) in audit +
  incident metadata.
- Manual review/correction: existing incident APIs let analysts edit/merge/relink; no
  automatic closure without a rule.
- **Never** create a firewall action or change response mode. Correlation may create a
  policy-evaluation decision only through the existing opt-in evaluation path (still
  dry-run).

Migration: additive columns/indexes; no destructive changes. Tests: duplicate alerts, below
threshold, window boundary, existing incident reuse, different source IPs not merged,
correlation disabled, rationale recorded, no response action triggered.

### 6. Response schema + API enrichment (modify existing)

Extend `ResponseActionRead` / `PolicyDecisionRead` (and a new detail contract) with safe
fields:

- `incident_number`, `incident_id` (already), `detection_source`, `rule_id`, `severity`
- `virustotal`: nullable object `{malicious_count, reputation, verdict, checked_at,
  source}` (cached/disabled/unknown)
- `whitelist`: `{matched, reason}`
- `approval`: `{status, approved_by, approved_at}` (already partially)
- `firewall`: `{executed, verified, status}` / `execution_result`
- `telegram_status`
- `block_expiry`

Add endpoints (RBAC `firewall:execute` for mutations, `firewall:read` for reads):

- `GET /api/response/actions/{id}/detail` (or enrich existing GET)
- `POST /api/response/manual-block` (existing firewall block reused; protected-IP +
  whitelist + dup checks; dry-run honored)
- `POST /api/response/manual-unblock`
- `GET /api/response/actions/{id}/audit` (incident/response audit timeline)

Do not change existing endpoint behaviour; only additive fields/endpoints.

### 7. Frontend (Next.js) — extend, do not rebuild

- `frontend/src/types/index.ts`: extend `ResponseActionRecord`, add reputation/whitelist/
  Telegram/detail types.
- `frontend/src/services/dashboard.ts`: new read calls; keep `server-only`.
- `frontend/src/lib/response-proxy.ts`: whitelist new mutation paths.
- `frontend/src/components/response-panels.tsx`: add manual block/unblock, detail/result
  view, approval/audit display.
- `frontend/src/app/(dashboard)/response/page.tsx` and `response-history/page.tsx`: show
  the required columns/fields and permission-gated actions.
- Add a whitelist management surface (page or panel) only if time permits; otherwise expose
  it via API + a compact panel.
- RBAC: hide controls without permission, but FastAPI remains authoritative.
- Preserve the dark SOC visual language and existing components.

### 8. Security invariants (must hold after changes)

- Response mode stays `dry_run`; `AUTO_BLOCK` never enabled by this work.
- `UBUNTU_FIREWALL_ENABLED=false`, `UBUNTU_FIREWALL_DRY_RUN=true`; no real UFW changes.
- `WAZUH_SYNC_ENABLED=false`; no scheduled sync enabled.
- `VIRUSTOTAL_ENABLED=false`, `TELEGRAM_ENABLED=false`,
  `INCIDENT_AUTO_CORRELATION_ENABLED=false` by default; no live external calls without
  approval.
- TLS verification on; no secret in source/logs/responses.
- Protected-IP + whitelist checks mandatory before any block recommendation.
- No `os.getenv`; all config through `Settings`.
- Migrations additive; no drops/truncates.

### 9. Test plan (must run, PostgreSQL test DB)

Backend `pytest` with `TEST_DATABASE_URL` pointing at the disposable `_test` database:

- Severity threshold match/no-match (policy engine).
- Whitelist exact/CIDR/expired/inactive; suppression never enables.
- VirusTotal counts 0, 2, 3, >3; threshold boundary; errors 401/429/timeout/5xx/malformed;
  disabled mode; cache hit/expiry; unknown never malicious.
- Duplicate alerts / dedupe preserved.
- Incident correlation: below/at threshold, window, duplicate reuse, rationale, no action.
- Approval / rejection happy path + invalid state; dry-run response no firewall call.
- Manual unblock; Telegram failure does not break workflow.
- RBAC: viewer/analyst/operator/admin allowed and denied cases.
- Frontend: `npm run lint`, `npm run typecheck`, `npm run build`.

Then run Alembic upgrade on the test DB and confirm head.

### 10. Verification deliverables

- `docs/phase-16-verification-report.md` — what was built, evidence, files, migrations,
  endpoints, test results, limitations, actual integration status, security verification.
- `docs/final-workflow-compliance.md` — stage-by-stage compliance with an honest verdict
  (`Fully / Mostly / Partially / Not compliant`); explicitly state Shuffle is not installed
  and VirusTotal/Telegram are implemented-but-disabled unless approved.

## Sequencing

1. Settings + `.env.example`.
2. Migrations + models (VT cache, whitelist, deliveries, correlation metadata).
3. VT client/service + tests.
4. Whitelist service/API + tests.
5. Telegram channel + tests.
6. Correlation service + wiring + tests.
7. Response API enrichment + manual block/unblock + audit + tests.
8. Frontend types/services/proxy/components/pages.
9. Full test + lint/typecheck/build run.
10. Verification + compliance docs.

## Approval gates (stop and ask before)

- Installing Shuffle or any new infrastructure/containers.
- Enabling scheduled Wazuh sync (`WAZUH_SYNC_ENABLED=true` or runtime start against real
  Wazuh).
- Changing UFW or performing a real firewall block/unblock.
- Enabling `AUTO_BLOCK`.
- Making real VirusTotal or Telegram calls / storing real API keys.
- Committing or pushing.

## Risks and rollback

- **External API dependency:** mitigated by opt-in default, cache, strict error mapping, and
  mocked tests. Rollback = disable setting; no schema rollback required for correctness.
- **Correlation false merges:** mitigated by conservative criteria, recorded rationale,
  manual correction, and no response side effect.
- **Schema growth:** additive migrations only; downgrade paths provided.
- **UI scope:** extend existing pages/components; avoid new UI framework.
