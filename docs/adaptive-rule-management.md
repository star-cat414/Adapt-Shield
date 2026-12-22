# AI-Assisted Attack Pattern Discovery and Rule Management

This document describes the Phase 23 extension of the existing SOC control plane. It does
not replace the FastAPI orchestrator, the Next.js dashboard, PostgreSQL, Wazuh, Suricata,
Nginx or UFW. The AI recommends and explains; **only an explicit administrator action can
deploy, disable or roll back a rule**.

## 1. Architecture changes

The existing Phase 17 AI intelligence foundation was extended rather than rebuilt:

- `backend/app/services/ai_intelligence/miner.py` — bounded anomaly scoring, pattern
  fingerprints, coverage classification and evidence enrichment. Coverage is one of
  `known_attack`, `known_intensity`, `potentially_unrecognized`, `benign_unusual`,
  `insufficient_evidence`. The UI uses **Potentially Unrecognized Attack Pattern** and never
  claims proven novelty.
- `backend/app/services/ai_intelligence/service.py` — discovery, deterministic/template
  generation with optional LLM prose enrichment, validation, historical simulation,
  approval hash pinning, deployment gate, immutable versions, rollback and feedback.
- `backend/app/services/ai_intelligence/validators.py` — strict schema, safe operator,
  threshold, conflict, ID and engine-compatibility checks. No `eval`, shell, SQL or
  arbitrary AI-generated executable code is accepted.
- `backend/app/integrations/rule_helper/` — the only deployment path. The FastAPI process
  calls a restricted, allow-listed helper over key-verified SSH on the Ubuntu host; there is
  no generic shell endpoint.
- `backend/app/api/routes/ai_intelligence.py` — canonical `/api/ai`, `/api/rules` routes
  plus `/api/adaptive/*` and `/api/security-rules/*` aliases that follow the requested API
  names.
- `frontend/src/app/(dashboard)/adaptive-detection/page.tsx` — discovery/approval hub.
- `frontend/src/app/(dashboard)/ai-recommendations/page.tsx` — recommendation detail,
  editor, validation and simulation.
- `frontend/src/app/(dashboard)/rules/page.tsx` — rule registry, versions, compare,
  rollback, disable and feedback.
- `frontend/src/components/adaptive-live-refresh.tsx` — subscribes to the **single**
  existing `/ws/security-events` socket via `useRealtimeEvents` and refreshes adaptive
  views on `adaptive_rule` events. It never opens a second WebSocket.

FastAPI remains the only component that talks to PostgreSQL, Wazuh, the Ubuntu helper and
the LLM/Telegram providers. The frontend only calls FastAPI through Next.js server routes.

## 2. Database changes

Existing canonical tables (`alerts`, `detection_rules`, `ai_rule_recommendations`,
`attack_patterns`, `rule_validation_results`, `rule_installation_history`, `audit_logs`) are
reused. Phase 23 adds only the missing logical history in migration
`a84e6c1f9d25_phase_23_adaptive_versions.py` (Alembic head/current: `a84e6c1f9d25`):

| Table | Purpose |
|---|---|
| `detection_rule_versions` | Immutable snapshots: content, config hash, change description, actor, approval/deployment status, validation and deployment results, previous-version reference. |
| `rule_simulation_results` | Historical simulation totals, matches, false-positive candidates, coverage, processing time and sufficiency flag. |
| `rule_analyst_feedback` | True Positive / False Positive / Expected Behavior / Needs Investigation, with actor and comment. |

Columns added to existing tables: `attack_patterns.coverage/anomaly_score/fingerprint`;
`ai_rule_recommendations.draft_version/content_hash/approved_content_hash/coverage/anomaly_score/fingerprint/response_action`;
`detection_rules.trigger_count/first_triggered_at/last_triggered_at/false_positive_count/true_positive_count`.

Approval pins `approved_content_hash`. Any meaningful edit creates a new draft, clears
approval and validation, and requires a new validation + approval. Deployment re-runs all
validators on the exact approved content before calling the helper. Rollback creates a new
version from the selected snapshot; history is never overwritten.

## 3. APIs

All mutation endpoints require `SYSTEM_SETTINGS_MANAGE` on the backend; read endpoints
require `ALERTS_READ`. Admin-only checks are therefore not dependent on UI state.

Canonical endpoints (prefix `/api`):

- `GET /ai/overview`, `POST /ai/discover`
- `GET /ai/patterns`, `GET /ai/patterns/{id}`
- `GET /ai/recommendations`, `GET /ai/recommendations/{id}`
- `POST /ai/recommendations/{id}/validate|approve|reject|edit|simulate|install`
- `GET /ai/recommendations/{id}/simulations`
- `GET /rules`, `GET /rules/{id}`, `POST /rules/sync-from-host`
- `POST /rules/{id}/enable|disable|rollback`
- `GET /rules/{id}/versions`, `GET /rules/{id}/compare`

Requested-name aliases:

- `GET /adaptive/rule-discovery/overview|candidates|candidates/{id}`
- `GET /adaptive/rule-recommendations`, `GET|POST /adaptive/rule-recommendations/{id}[/action]`
- `GET /security-rules`, `GET /security-rules/{id}`, `GET /security-rules/{id}/versions|compare`
- `POST /security-rules/{id}/deploy|disable|rollback|feedback`
- `GET /security-rules/deployments`, `GET /security-rules/audit-logs`

## 4. Deployment architecture

1. Verify approval and exact `approved_content_hash`.
2. Re-run schema, syntax, safety, conflict and engine-compatibility validators.
3. Allocate a non-colliding Suricata SID / Wazuh rule ID from DB + host maxima.
4. Call the restricted helper to install into `local.rules` or `local_rules.xml` only —
   never the whole configuration. The helper makes a timestamped backup first.
5. The helper validates the resulting file, reloads only the affected service and checks
   health. FastAPI then asks the helper to list loaded rules and verifies that the installed
   ID is actually present; a successful file write that the engine did not load is treated as
   a failed deployment and the helper's restore path is called.
6. The recommendation, rule registry, version snapshot, installation history and audit log
   are updated in one transaction. Failed installs are recorded as `install_failed` and are
   never marked active. Retrying requires a fresh validation and explicit approval.
7. Application-level rules can be activated in the database without restarting engines.
   Initially every recommendation uses `response_action=alert_only`; blocking actions are
   outside this workflow.
8. Install, rollback and enable/disable calls are serialized by an in-process deployment
   lock so two concurrent admin requests cannot race on the same rule file. RBAC, hash
   pinning and re-validation still run inside the lock and cannot be bypassed by it.

Admin AI/rule mutations use a fixed-window limiter keyed by action and user:
`AI_MUTATION_RATE_LIMIT` (default 30), `AI_DEPLOYMENT_RATE_LIMIT` (default 8) and
`AI_RATE_LIMIT_WINDOW_SECONDS` (default 60) in the backend environment. Exceeding a limit
returns HTTP 429 with `Retry-After`; RBAC, validation and the deployment lock remain the
authoritative safety controls. The limiter is in-process and therefore per FastAPI worker.

After each successful alert-ingestion batch, `refresh_rule_trigger_counts()` updates
`detection_rules.trigger_count/first_triggered_at/last_triggered_at` in the same database.
That refresh is best-effort and isolated: a counter failure is logged and rolled back
without discarding the ingested alerts.

Realtime events published to the shared socket (`type=adaptive_rule`) include
`pattern_discovered`, `recommendation_generated`, `recommendation_validated`,
`recommendation_approved`, `recommendation_rejected`, `recommendation_edited`,
`simulation_completed`, `rule_deployed`, `deployment_failed`, `rule_enabled_changed` and
`rule_rolled_back`. The browser resolves the socket from `NEXT_PUBLIC_WS_URL`, then
`NEXT_PUBLIC_API_URL`; a server-only loopback API URL is ignored because it would drop the
HttpOnly session cookie. In the local lab, page ports 3000/3001 map to FastAPI port 8000 on
the same host; a deployed proxy should terminate `/ws` on the cookie domain (or set a public
`NEXT_PUBLIC_WS_URL`). Telegram delivery uses the existing delivery ledger with stable dedupe
keys (`adaptive-pattern:*`, `adaptive-rec:*`, `adaptive-deploy:*`, `adaptive-rollback:*`), so
repeated discovery/deploy calls do not re-notify.

## 5. Verification performed

- Alembic head and database current revision: `a84e6c1f9d25`.
- Backend targeted suites `tests/test_ai_intelligence.py` and
  `tests/test_database_schema.py::test_schema_matches_models`: 22 passed. Covered flows include
  approval hash pinning, failed helper install, health verification failure with restore,
  retry after failure, unsafe edited content, rate-limit 429 responses, deployment-lock
  serialization, ingestion trigger-count refresh, authenticated WebSocket delivery,
  Telegram dedupe and AI-provider fallback.
- Frontend `npm run lint`, `npm run typecheck`, `npm run build`: clean; production build
  includes `/api/security-rules/[...path]` and `/adaptive-detection`.
- Live smoke test: login `200`; `/api/adaptive/rule-discovery/overview`,
  `/api/adaptive/rule-recommendations`, `/api/security-rules` and Wazuh health all `200`;
  `/login` and `/adaptive-detection` render `200`.
- Ubuntu at `192.168.1.8`: SSH host key verified against pinned key, then `wazuh-manager`,
  `wazuh-indexer`, `wazuh-dashboard`, `suricata`, `nginx`, `ssh` all active; Wazuh API and
  Indexer reachable through the SSH tunnel.
- Full backend suite (`TEST_DATABASE_URL` pointed at `automated_incident_response_test`):
  `279 passed, 1 warning in 834.07s`.
- Browser verification (Playwright/Chromium via the BFF on `http://localhost:3000`): all
  three pages return `200` with no horizontal overflow at desktop (1440), tablet (820) and
  mobile (390) viewports, and render real records (6 patterns, 4 pending, 2 installed,
  30 registered rules). Production `Secure` session cookies are dropped by browsers over
  plain HTTP on a LAN IP, so LAN-IP browser sign-in needs HTTPS or
  `AIR_SESSION_COOKIE_SECURE=false`; `localhost` is unaffected.
- Kali reachability re-checked on the new subnet: a full `192.168.1.0/24` ping sweep found
  only the router (`.1`), the Windows host (`.7`) and Ubuntu (`.8`); the configured Kali MAC
  is absent and SSH is closed on the only other ARP entries (`.2`, `.3`). The Kali VM is
  powered off or not attached to this network, so the updated scanner runner could not be
  deployed and `KALI_HOST` was left unchanged.

## 6. Known limitations

- Separate tables named `rule_approval_history`, `rule_deployments`, `rule_rollback_history`,
  `rule_performance_metrics` and `rule_audit_logs` were **not** created. The equivalent data
  is stored in reused canonical tables plus the three new Phase 23 tables above.
- The rate limiter and deployment mutex are in-process only. A multi-worker uvicorn setup
  would need a shared store/distributed lock; the single-process lab uses the built-in guards.
- LLM prose enrichment is optional and was not tested against a real provider. Without a
  provider the deterministic template path is used.
- Telegram dedupe is implemented through the existing delivery ledger; live delivery to the
  configured bot was not exercised during these checks.
- WebSocket integration refreshes the adaptive pages, but does not yet render a dedicated
  per-event timeline.
- The lab Kali host is still configured as `192.168.137.236` and was not found anywhere on
  the new `192.168.1.0/24` subnet (see verification above). When it is reachable again,
  update `KALI_HOST` in `backend/.env`, the scanner allowlist on Kali, and deploy the
  updated `ubuntu/scanner/air-scan-runner`.
- Firewall response mode remains `dry_run` with AUTO_BLOCK off. Protected IPs include the
  new Ubuntu address `192.168.1.8` and the Windows host (lease changed to `192.168.1.20`
  on 2026-12-18; both `.7` and `.20` are listed).
- Since 2026-12-18 the Ubuntu host answers ICMP and HTTP/80 (school portal) but SSH/22 and
  the Wazuh ports time out from Windows, so the SSH tunnel cannot (re)connect and the Wazuh
  health endpoint reports `degraded`/`connection_refused` until SSH/Wazuh on Ubuntu are
  reachable again. The tunnel process keeps retrying every 5s and recovers automatically.
  Stored alerts, patterns and recommendations remain fully usable meanwhile.

## 7. Step-by-step demonstration

1. **Ingest real events.** In Wazuh, sync a bounded window manually (continuous sync stays
   off). Confirm events exist under Alerts and that “No Data Available” disappears.
2. **Discover.** Open **Tools → Adaptive Detection** or **AI Attack Intelligence** and run
   discovery. The miner compares behavioral fingerprints with existing rules and records
   patterns as `potentially_unrecognized` only when evidence is sufficient.
3. **Review.** Open `/ai-recommendations`, select a pending recommendation, inspect the AI
   explanation, supporting events, existing-rule comparison, false-positive notes and the
   suggested rule content.
4. **Simulate.** Click **Simulate History**. If fewer than five supporting events or five
   historical events exist, the UI honestly shows “Insufficient Data for Reliable
   Simulation”; no precision/recall numbers are invented.
5. **Edit (optional).** Use the structured editor or advanced content editor. Any meaningful
   change creates a new draft version and clears approval/validation.
6. **Validate.** Run validation. A failure blocks approval and deployment until corrected.
7. **Approve.** An administrator confirms explicitly. The exact content hash, approver and
   timestamp are stored.
8. **Deploy.** Click install/deploy. The system revalidates, backs up, installs only the
   narrow rule file, reloads the affected engine and checks health. On failure the previous
   configuration is restored and the exact reason is shown.
9. **Monitor.** `/rules` shows version, trigger count, first/last trigger and status. Submit
   True Positive / False Positive / Expected Behavior / Needs Investigation feedback; one
   false-positive report never auto-whitelists an IP or disables a rule.
10. **Roll back.** In `/rules`, open version history, compare versions and choose **Restore**.
    Rollback creates a new version from the selected snapshot, requires approval, and keeps
    all earlier versions and audit records.

## 8. Safe test of a newly discovered pattern

Use the disposable test database (`*_test`) and the in-process `FakeRuleHelper` for
automated tests; never run integration tests against production rule files. For a manual lab
check, use Suricata/Wazuh rule IDs above the existing maxima, confirm the backup path in
`security-rules/deployments`, and roll back immediately if health or loaded-rule
verification fails. The administrator remains the only actor that can move a recommendation
from `pending_review` to `approved` or from `approved` to an installed rule.
