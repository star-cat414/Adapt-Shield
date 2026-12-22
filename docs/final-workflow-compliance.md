# Final workflow compliance

Status: **Mostly compliant — implemented and tested in code, not fully live-enabled.**
Date: 2026-12-10
Scope: the required end-to-end workflow

```
Attacker → Suricata/Nginx → Wazuh Agent → Wazuh Manager → severity threshold
  → Indexer/SOAR → whitelist → VirusTotal IP reputation → malicious count ≥ 3
  → response recommendation → approval / firewall action → Telegram
  → dashboard → incident DB
```

Companions: `docs/phase-16-gap-analysis.md`, `docs/phase-16-implementation-plan.md`,
`docs/phase-16-verification-report.md`.

## Verdict

**Mostly compliant.**

Every stage of the required workflow now exists in code and is covered by the executed test
suite, with safe, fail-closed defaults. It is **not** rated Fully compliant because:

1. **No SOAR product.** Shuffle is absent by decision. FastAPI provides native orchestration.
   This is a real architectural difference from a Shuffle-based workflow, and it is not
   represented as Shuffle.
2. **External channels are not live-enabled.** VirusTotal and Telegram are implemented and
   tested with mocks, but `VIRUSTOTAL_ENABLED=false` and `TELEGRAM_ENABLED=false`. No real
   API key / bot token is configured and no real request was made.
3. **Firewall remains dry-run/gated.** No real UFW block or unblock was performed.
4. **No live end-to-end demonstration** was executed in this session; the verdict rests on
   code inspection plus the passing unit/integration suite and frontend build.

These are deliberate safety choices, not silent omissions. Correlation, scheduled Wazuh sync
(configured; lab unreachable), `AUTO_BLOCK` (configured but execution-gated) and the whitelist
UI were enabled at explicit user request. The remaining items are listed at the end.

## Stage-by-stage status

| # | Stage | Status | Evidence |
|---|-------|--------|----------|
| 1 | Attacker / lab traffic | Present (lab) | Documented Kali simulation; outside application code. |
| 2 | Suricata / Nginx detection | Present (lab) | Wazuh decoders populate `alerts` (`source_type`, `alert_category`, `http_*`, `request_path`). |
| 3 | Wazuh Agent → Manager | Present (lab) | `app/integrations/wazuh/` clients with TLS verification, timeouts, retries. |
| 4 | Wazuh Manager → Indexer ingest | Present | `app/services/alert_ingestion/ingestion_service.py`; dedupe by `wazuh_alert_id`, per-batch commit. |
| 5 | Severity threshold | Present | Policy `conditions` + legacy `severity_threshold` via `effective_conditions`; covered by tests. |
| 6 | Indexer / SOAR | Partial (by design) | Indexer path real. No Shuffle/SOAR product; FastAPI orchestrates. Documented, not hidden. |
| 7 | Whitelist | Present | `ip_whitelist` model, service, RBAC API; suppress-before-VT ordering; tests. |
| 8 | VirusTotal IP reputation | Present, disabled | `app/integrations/virustotal/` + `virustotal_service.py`; cache, strict parse, safe errors. |
| 9 | Malicious count ≥ threshold (default 3) | Present, disabled | Threshold decision in `virustotal_service`; tests at 0/1/2/3/>3. |
| 10 | Response recommendation | Present | Policy decisions enriched with VT + whitelist context; no auto-block. |
| 11 | Approval / firewall action | Present, dry-run | `response_engine` approve/reject + `firewall_service`; all gates enforced. |
| 12 | Telegram notification | Present, disabled | `app/integrations/telegram/` + delivery audit in `notification_deliveries`. |
| 13 | Response dashboard | Present | Enriched list/history, manual block/unblock, `/response-history/[id]` with audit, `/whitelist` management page. |
| 14 | Incident DB | Present | Incidents + links + notes + evidence + audit; deterministic correlation enabled in the development `.env`. |

## Requirement traceability

### VirusTotal

| Requirement | Result |
|---|---|
| Official API | Yes — v3 `GET /ip_addresses/{ip}`, key in `x-apikey`. |
| Backend-only key | Yes — `SecretStr`, never serialized to DTO/frontend/logs. |
| Correct malicious count | Yes — parsed from `last_analysis_stats.malicious`, validated non-negative int. |
| Default threshold 3, configurable | Yes — `VIRUSTOTAL_MALICIOUS_THRESHOLD` default `3`. |
| Configurable cache TTL | Yes — `VIRUSTOTAL_CACHE_TTL_SECONDS`. |
| Handle timeout / rate-limit / invalid key / API errors | Yes — mapped to `unknown` + `manual_review`, never malicious. |
| Unknown never malicious | Yes — enforced in service and asserted in tests. |
| Mocked tests 0/1/2/3/>3 | Yes — `tests/test_phase16.py`. |
| No real calls without approval | Yes — disabled by default; tests use mocks only. |

### Shuffle SOAR

| Requirement | Result |
|---|---|
| Shuffle absent documented | Yes — gap analysis + this document. |
| FastAPI orchestration evaluated | Yes — retained as the deterministic orchestrator. |
| Not installed without approval | Yes — nothing installed. |
| Never claimed as Shuffle | Yes — wording distinguishes native orchestration from SOAR. |

### Dashboard

| Field / action | Result |
|---|---|
| Incident ID / number (+ link) | Present |
| Source IP | Present (`target_ip`) |
| Detection source | Present |
| Rule ID | Present |
| Severity | Present |
| VirusTotal malicious count | Present |
| Reputation label | Present |
| Whitelist status | Present |
| Response decision | Present |
| Approval (+ actor/time) | Present |
| Firewall result | Present |
| Block expiry | Present |
| Unblock (manual) | Present |
| Telegram status | Present |
| Audit history | Present (`/response-history/[id]`) |
| Approve / reject | Present (RBAC-gated) |
| Manual block / manual unblock | Present (RBAC-gated) |
| View execution results | Present (detail page) |
| RBAC enforced by FastAPI | Yes — UI only hides controls. |

### Correlation

| Requirement | Result |
|---|---|
| Configurable criteria | Yes — window, min alerts, severity threshold, IP + rule key. |
| Preserve alerts | Yes — links, never mutates/deletes alerts. |
| Avoid duplicate incidents | Yes — reuses open incident by correlation key. |
| Record grouping rationale | Yes — `correlation_reason`, `correlation_metadata`, audit event. |
| Manual review / correction | Yes — incidents remain editable through existing lifecycle. |
| Never auto-trigger firewall | Yes — test asserts zero response actions created. |

## Security invariants

| Invariant | Result |
|---|---|
| Response mode | `dry_run` (AUTO_BLOCK briefly enabled at explicit user request, then restored per final instruction; currently off, `execution_allowed=false`). |
| `AUTO_BLOCK` cannot execute | Yes — mode is `dry_run`; `execution_gate` returns "backend dry-run is enabled". |
| Firewall probing | `UBUNTU_FIREWALL_ENABLED=true` for status probing via the restricted helper (verified reachable + UFW active); dry-run on in backend and helper, so no real execution. |
| Wazuh sync | Off by default (`WAZUH_SYNC_ENABLED=false`); SSH tunnel up and Manager/Indexer reachable through it; ingestion manual. |
| VirusTotal / Telegram | **Live-enabled** with owner-supplied backend-only credentials; VT lookups and Telegram test delivery verified. |
| TLS verification on | Yes — VT, Telegram, Wazuh. |
| Protected-IP validation mandatory | Yes — before policy, response and firewall. |
| Whitelist mandatory | Yes — checked before VT and manual block; suppress-only. |
| Whitelist management | UI at `/whitelist`; API requires `whitelist:manage`, reads `whitelist:read`. |
| No arbitrary SSH/sudo | Yes — restricted helper only. |
| No secrets in source/logs | Yes — `SecretStr`, sanitized audit, safe error classes. |
| No destructive DB ops | Yes — additive migration `e2b4c6d8f901`. |
| No real UFW changes | Yes — none performed. |
| Tests hermetic | Yes — `tests/conftest.py` pins integration toggles off regardless of `.env`. |

## Verification evidence

- Backend suite (PostgreSQL test DB): **227 passed, 0 failed** (latest full run).
- `tests/test_phase16.py`: 36 tests (28 unit, 8 DB-backed) covering VT thresholds/errors,
  Telegram success/failure/no-op, whitelist matching/suppression, RBAC mapping, correlation
  grouping/dedupe/no-side-effect.
- Frontend `npm run lint` — passed.
- Frontend `npm run typecheck` — passed.
- Frontend `npm run build` — passed; `/response-history/[id]`, `/whitelist`, `/network`, `/web-security`, `/tools` and `/telegram` routes built (39 routes).
- Alembic head `e2b4c6d8f901` applied to the development DB.

## What "Mostly compliant" does not mean

It does **not** mean the live system has blocked a real attacker or orchestrated via Shuffle.
VirusTotal lookups and Telegram delivery are now live-verified, but real firewall execution
has still never occurred (dry-run in both layers). A "Fully compliant" rating would require
the blocked items below to be approved, configured, and demonstrated end to end.

## Approval gates: current status

Done in this session (at explicit user request):

- Automatic correlation enabled in the development `.env`.
- Whitelist management page added at `/whitelist`.
- Firewall status probing enabled (`UBUNTU_FIREWALL_ENABLED=true`, dry-run kept); SSH tunnel up,
  Wazuh Manager/Indexer reachable, servers running for a live demo.
- VirusTotal live-enabled with the owner's key (real lookups verified, cached).
- Telegram live-enabled with the owner's bot token/chat id (audited test delivery `sent`).
- One approved UFW rule added: SSH (`22/tcp`) from Kali `192.168.1.22` only.

Still requiring explicit approval / missing inputs:

1. Installing Shuffle or any new SOAR infrastructure — **not done** (FastAPI engine kept).
2. Enabling real firewall execution (dry-run off in backend and/or helper).
3. A real firewall block / unblock.
4. A rehearsed live end-to-end demonstration generating fresh Kali traffic and ingesting it
   (infrastructure verified live; continuous sync remains off unless explicitly enabled).
