# Phase 16 — Final workflow gap analysis

Status: **Step 1 inspection complete. No Phase 16 code written yet.**
Date: 2026-12-10
Scope: verify the end-to-end workflow
Attacker → Suricata/Nginx → Wazuh Agent → Wazuh Manager → severity threshold →
Indexer/SOAR → whitelist → VirusTotal IP reputation → malicious count ≥ 3 →
response recommendation → approval/firewall action → Telegram → dashboard →
incident DB.

This document records what already exists, what is missing, and the evidence for each
claim. It deliberately distinguishes "present and wired" from "present but disabled" and
from "absent". A helper, setting, or UI placeholder is **not** treated as a working
integration.

## Method

Inspected the current working tree (`automated-incident-response/`, branch `main`,
uncommitted Phase 15 + docs consolidation). Evidence is file/line references in this
repository. No live infrastructure was contacted; no VirusTotal, Shuffle, Telegram, Wazuh,
or firewall call was made during this inspection.

Baseline previously reported (not re-run in this step): 189 backend tests, frontend
`lint`/`typecheck`/`build` (32 routes), Alembic head `d4a6b8c3e5f7`. These are re-verified in
the implementation/verification step.

## Workflow stage status

| # | Stage | Status | Evidence / notes |
|---|-------|--------|------------------|
| 1 | Attacker / lab traffic | Present (lab) | Kali attack simulation is documented; not part of the application code. |
| 2 | Suricata / Nginx detection | Present (lab) | Events arrive through Wazuh decoders; source-derived fields stored in `alerts` (`source_type`, `alert_category`, `http_*`, `request_path`). |
| 3 | Wazuh Agent → Manager | Present (lab) | Manager/Indexer clients in `app/integrations/wazuh/` with TLS verification, timeouts, retries. |
| 4 | Wazuh Manager → Indexer ingest | Present | `app/services/alert_ingestion/ingestion_service.py`; dedupe by `wazuh_alert_id`, per-batch commit, status persistence. |
| 5 | Severity threshold | Present | Policy engine `conditions` + legacy `severity_threshold` via `effective_conditions`; `match_policy` in `app/services/policy_engine/`. |
| 6 | Indexer/SOAR | **Partial** | Indexer path is real. There is **no SOAR** (no Shuffle, no compose file, no orchestration service). FastAPI is the response controller, not a SOAR product. |
| 7 | Whitelist | **Absent as data/config** | Only request-path "allowlists" (`*-proxy.ts`) and environment protected IPs/CIDRs exist. No analyst-managed whitelist entity, API, or UI. |
| 8 | VirusTotal IP reputation | **Absent** | No client, settings, cache, schema, UI, or tests. |
| 9 | Malicious count ≥ 3 decision | **Absent** | No VirusTotal data and therefore no threshold logic. |
| 10 | Response recommendation | Partial | Policy decisions (`recommend_block` / `require_approval`) are recorded, but they do not incorporate VirusTotal or whitelist. |
| 11 | Approval / firewall action | Present, disabled | `response_engine.approve_decision` + `firewall_service`; `dry_run` default, `UBUNTU_FIREWALL_ENABLED=false`, `UBUNTU_FIREWALL_DRY_RUN=true`, AUTO_BLOCK never on by default. |
| 12 | Telegram notification | **Absent** | Notification service supports in-app and optional SMTP email only. |
| 13 | Response dashboard | **Partial** | Shows mode, pending approvals, recent history, expiring blocks. Missing required fields/actions (see below). |
| 14 | Incident DB | Present | `incidents`, `incident_alerts`, notes, evidence, audit log; **manual** creation only, no automatic correlation. |

## Detailed findings

### 1. VirusTotal IP reputation — absent

- No occurrence of `virustotal` / `VT` anywhere in backend, frontend, settings, or tests.
- No settings such as `VIRUSTOTAL_API_KEY`, `VIRUSTOTAL_ENABLED`, threshold, or cache TTL in
  `backend/app/core/config.py` or `backend/.env.example`.
- No HTTP client under `app/integrations/` and no persistence table for cached verdicts.
- Consequence: the "malicious count ≥ 3" decision rule and the reputation fields on the
  dashboard cannot exist yet. This is the largest missing piece.

Required safe implementation (see plan):

- Backend-only official VirusTotal v3 API client (`X-Apikey`, never in the browser).
- Explicit opt-in gate (`VIRUSTOTAL_ENABLED=false` default) — no live calls without
  approval.
- Correct malicious count from `last_analysis_stats.malicious` (int), not a heuristic.
- Configurable threshold (default **3**), cache TTL, timeouts, bounded retries.
- Explicit handling of timeout, rate limit (HTTP 429), invalid key (401/403), malformed
  response, and API errors. Unknown/error states are **never** treated as malicious.
- Mocked tests for counts 0, 1, 2, 3, >3 and every error class.
- Decision rules: `malicious_count >= threshold` → eligible for review/recommendation;
  `< threshold` → low risk; error/unknown → manual review, never auto-block.

### 2. Shuffle SOAR — absent

- No `docker-compose`, no Shuffle container/service, no SOAR webhook integration, no
  Shuffle API client. Repository contains only `backend/`, `frontend/`, `ubuntu/`, `docs/`.
- FastAPI already performs deterministic orchestration (ingest → policy → response →
  firewall → notifications). This is **native application orchestration**, not Shuffle.
- Trade-off: adding Shuffle would add a new infrastructure dependency (Docker/Compose,
  webhook secrets, another attack surface, operational overhead) for a project whose
  response logic is intentionally small, deterministic, and auditable. The safe default is
  to keep FastAPI orchestration and document that Shuffle is **not** installed.
- Decision for this phase: do **not** install Shuffle or claim parity. If required later,
  it needs explicit approval and an integration design (webhook signing, no secrets in
  frontend, idempotency).

### 3. Telegram notification — absent

- `notification_service.py` creates in-app notifications and optionally sends SMTP email
  (`EMAIL_ENABLED=false` by default). There is no Telegram bot token, chat id, HTTP call,
  or delivery-status field.
- Required safe implementation: optional Telegram channel behind
  `TELEGRAM_ENABLED=false`, bot token and chat id server-side only, bounded retries,
  timeout, and **delivery status recorded per response/incident**. Failures must never
  block the originating workflow. When unconfigured, it is a clean no-op, not an error.

### 4. Whitelist — absent as a managed feature

- "Whitelist" matches in the codebase are only HTTP proxy route allowlists
  (`frontend/src/lib/*-proxy.ts`).
- Protected IPs/CIDRs exist as environment configuration
  (`PROTECTED_IPS`, `PROTECTED_CIDRS`) and are enforced by `protected_reason()`; this is a
  hard safety block, not an analyst-managed allow/ignore list.
- Consequence: a benign/known-good IP cannot be excluded by an analyst, and the workflow
  cannot record "whitelisted → skip response" as a first-class decision.
- Required safe implementation: additive `ip_whitelist` table (IP or CIDR, reason, creator,
  active flag, optional expiry), service + API with RBAC, and evaluation ordering that
  treats a whitelist match as "no response / low risk" **before** VirusTotal and block
  recommendations. Whitelist must never enable an action.

### 5. Automatic incident correlation — absent

- Incidents are created **only** through `incident_service.create_incident` (manual API),
  with explicit `alert_ids`. No background or ingestion-time correlation.
- The only "correlation" in code is HTTP request IDs in `core/middleware.py`.
- Consequence: repeated alerts from the same source/rule do not produce or extend an
  incident automatically, and there is no grouping rationale record.
- Required safe implementation: deterministic, configurable correlation service invoked
  after ingestion; criteria (source IP + rule/category + time window + minimum count) stored
  in incident/audit metadata; preserve alerts; avoid duplicate incidents; support manual
  review/correction; **never** trigger a firewall action.

### 6. Response dashboard — partial

Current `/response` page shows: active mode banner, dry-run/helper gates, counts,
mode controls, pending approvals (approve/reject), recent history, expiring blocks (read
only). Current `ResponseActionRecord` DTO exposes decision/action, target IP, status, mode,
reason/result, timestamps.

Missing required display fields:

- Incident ID / incident number and link
- Detection source and rule ID
- Severity
- VirusTotal malicious count and reputation label
- Whitelist match status/reason
- Explicit response decision (recommend/approve/reject) and approval actor/time
- Firewall execution result and block expiry
- Unblock control per active block
- Telegram delivery status
- Audit history for the decision/incident
- Manual block / manual unblock controls in the response context
- "View execution results" detail

RBAC must remain enforced by FastAPI (UI only hides controls; it is not the security
boundary).

### 7. Severity threshold — present

- `PolicyConditions.threshold` and legacy `severity_threshold`, normalized by
  `effective_conditions`, evaluated by `match_policy`.
- Wazuh `rule_level` → incident `suggest_severity` mapping also exists.
- Not a gap, but Phase 16 must prove it with tests and make the threshold visible in the
  response decision explanation.

### 8. Safety invariant audit (current)

| Invariant | Current state |
|---|---|
| Response `dry_run` | `UBUNTU_FIREWALL_DRY_RUN=true`; response mode defaults to `dry_run`. |
| `AUTO_BLOCK` | Never enabled by default; requires admin + every gate. |
| Firewall disabled unless approved | `UBUNTU_FIREWALL_ENABLED=false`; approval/execution gated. |
| Wazuh sync off by default | `WAZUH_SYNC_ENABLED=false`. |
| TLS verification on | `WAZUH_SSL_VERIFY=true`; no disable path in production. |
| Protected-IP validation | Mandatory in policy + response + firewall. |
| Whitelist mandatory | **Missing** — must be added and must only suppress, never enable. |
| No arbitrary SSH/sudo | Restricted helper only; no free-form command API. |
| No secrets in source/logs | Secrets use `SecretStr`; audit sanitizes sensitive keys. New VT/Telegram secrets must follow this. |
| No destructive DB ops | Migrations are additive; no drops of user data. |
| No real UFW changes | Firewall disabled + dry-run; no real changes in this phase. |

### 9. Test baseline relevant to Phase 16

Existing patterns: `backend/tests/test_response_engine.py`,
`test_notifications.py`, `test_policy_engine*.py`, `test_firewall*.py`, plus a
`conftest.py` that isolates test settings and skips PostgreSQL integration tests unless
`TEST_DATABASE_URL` is set. A disposable test database
(`automated_incident_response_test`) is available locally.

There are **no** tests for VirusTotal, Telegram, whitelist, automatic correlation, or the
new dashboard fields. These must be added and run.

## Verdict for Step 1

The delivered platform already implements the core ingestion, policy, incident, response,
firewall-gating, notification-center, and audit foundations. The **final workflow is not
complete** because the following are missing or only partial:

1. VirusTotal IP reputation + malicious-count ≥ threshold decision (absent).
2. Whitelist as an analyst-managed safety control (absent).
3. Automatic incident correlation (absent).
4. Telegram notification (absent).
5. Response dashboard required fields/actions (partial).
6. Shuffle SOAR (absent; FastAPI orchestration only — do not claim otherwise).

No claim of full compliance is made. Phase 16 implementation must add only these safe
pieces and then re-verify the whole suite.
