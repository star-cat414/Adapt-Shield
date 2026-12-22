# Policy engine (Phase 7)

Phase 7 is a **decision-only** policy engine. It evaluates stored alerts (and
optional incident context) against declarative policies and records
explainable decisions. It never executes firewall/SSH commands and never
blocks IPs — block/unblock outcomes are recommendations for later phases.

```text
Stored alert (Phase 5) ─┐
                        ├─→ load enabled policies (priority order)
Incident context (opt.) ┘    → exclusions → conditions (AND) → threshold → cooldown
                             → conflict rule → protected-IP safety check
                             → decision (dry-run ResponseAction) + audit event
```

## Code layout

| Module | Responsibility |
|---|---|
| `backend/app/services/policy_engine/schemas.py` | Declarative condition schema (`PolicyConditions`), strict validation, IP/CIDR canonicalization |
| `backend/app/services/policy_engine/conditions.py` | Effective conditions (stored JSON + legacy-column fallback), protected-IP rules |
| `backend/app/services/policy_engine/matcher.py` | Per-policy AND matching with per-condition explanations |
| `backend/app/services/policy_engine/evaluator.py` | Deterministic evaluation, conflict strategy, dedupe, decision persistence, evaluations listing |
| `backend/app/services/policy_engine/decision.py` | Decision value object |
| `backend/app/services/policy_service.py` | Policy CRUD (soft delete), enable/disable, history, approve/reject |
| `backend/app/api/routes/policies.py` | Management + evaluation endpoints |
| `backend/app/services/alert_ingestion/ingestion_service.py` | Optional post-ingestion auto-evaluation hook |

## Condition system

Conditions are validated JSON data — never Python, SQL, shell or any other
executable content. Unknown keys are rejected. Semantics: **AND** — every
present condition must pass; absent conditions are skipped. An alert missing
a field required by a present condition fails that condition with an
explanatory detail (evaluation never crashes on partial alerts).

| Condition | Fields | Meaning |
|---|---|---|
| Rule | `rule.min_level`, `rule.max_level` (0–15), `rule.ids` (Wazuh rule IDs) | Alert rule level / ID match |
| Source | `source.ip`, `source.cidrs` | Alert `source_ip` equals or falls in a CIDR |
| Destination | `destination.ip`, `destination.cidrs` | Same for `destination_ip` |
| Protocol | `protocol` | Case-insensitive exact match (`tcp`, `udp`, …) |
| Source type | `source_type` | `suricata` / `nginx` / `wazuh` / `unknown` |
| Category | `category` | Matches alert category **or** a rule group (case-insensitive) |
| Threshold | `threshold.count` (1–10000), `threshold.window_seconds` (1–86400) | At least N matching alerts (same rule + source IP) within the window ending at the alert timestamp |
| Incident | `incident.min_severity`, `incident.statuses` | Requires incident context; fails with explanation when absent |

Example:

```json
{
  "rule": { "min_level": 10 },
  "source": { "ip": "192.0.2.10" },
  "threshold": { "count": 5, "window_seconds": 300 }
}
```

Legacy fallback: when a policy has no `conditions` (Phase 2 policies), the
effective conditions are derived from `severity_threshold` (→ `rule.min_level`),
`max_alert_count` and `time_window_seconds` (→ threshold). Stored conditions
fill gaps from those columns when fields are absent.

## Evaluation & conflict strategy (deterministic)

1. Load **enabled** policies; sort by `priority` descending, then
   `created_at`, then `id`.
2. Per-policy exclusions (`excluded_source_ips` / `excluded_destination_ips`,
   IP or CIDR lists) suppress that policy before matching.
3. Conditions are matched (AND). Threshold counts are computed from stored
   alerts. Cooldown (`cooldown_seconds` since `last_triggered_at`) suppresses
   a match with reason `cooldown_active`.
4. Matching policies are grouped at the highest priority present:
   - conflicting intended actions in that group → `NO_ACTION` with an explicit
     conflict explanation (never a silently chosen dangerous action);
   - otherwise the earliest-created policy in the group wins.
5. IP safety (below) can downgrade a block intent to `IGNORE`.
6. The decision is persisted (below) with a full per-policy explanation
   (matched, exclusions, failed checks, invalid stored conditions).

## Decision types

| Decision | Meaning | Execution status |
|---|---|---|
| `NO_ACTION` | No policy matched, conflict, or no enabled policies | `not_applicable` |
| `IGNORE` | Winning policy says ignore, or block suppressed by IP safety | `not_applicable` |
| `LOG_ONLY` | Winning policy is log-only | `not_applicable` |
| `CREATE_INCIDENT` | Winning policy recommends incident creation (not auto-created in Phase 7) | `not_applicable` |
| `REQUIRE_APPROVAL` | Block/unblock intent on a policy with `requires_approval` | `pending_approval` |
| `RECOMMEND_BLOCK` | Block recommended for the alert source IP | `not_applicable` |
| `RECOMMEND_UNBLOCK` | Unblock recommended for the alert source IP | `not_applicable` |

All decisions are stored as `response_actions` rows with
`action_type='policy_evaluation'` and `execution_mode='dry_run'`;
`executed_at` is always `NULL` in Phase 7. Approving a pending decision
(`approved`) still executes nothing — it marks the recommendation as cleared
for a later execution phase. Rejecting sets `rejected`.

**Idempotency:** each decision carries a unique `dedupe_key` =
SHA-256(alert + incident + enabled policy id:version set). Re-evaluating the
same event with unchanged policies returns the existing row.

## IP safety and exclusions

Before any block recommendation, the target (alert source IP) is checked:

- missing/invalid → suppressed (`IGNORE`, “missing or invalid”);
- loopback, unspecified, multicast, broadcast (`255.255.255.255`) and
  link-local → suppressed (protected);
- configured `PROTECTED_IPS` / `PROTECTED_CIDRS` → suppressed.

Configuration is validated at startup — invalid values fail fast, never
silently ignored:

```dotenv
PROTECTED_IPS=192.168.56.10,10.0.0.5
PROTECTED_CIDRS=192.168.56.0/24
```

Add your Ubuntu/Windows management and trusted addresses here; no
environment addresses are hardcoded. Private/public classification alone is
never used as a decision. Per-policy excluded IP/CIDR lists additionally
suppress individual policies.

## Policy management API

Reads/evaluations: `policies:read` (Administrator, Analyst, Operator).
Mutations: `policies:manage` (Administrator only). Viewer has no policy access.

| Endpoint | Description |
|---|---|
| `GET /api/policies` | List with `search`, `is_enabled`, `action_type`, `policy_category`, pagination/sort |
| `GET /api/policies/{id}` | Policy detail (incl. version, conditions, exclusions) |
| `POST /api/policies` | Create (unique name → `409`) |
| `PUT /api/policies/{id}` | Update permitted fields; increments `version` |
| `PATCH /api/policies/{id}/status` | Enable/disable |
| `DELETE /api/policies/{id}` | **Soft delete**: disables the policy, history preserved |
| `GET /api/policies/{id}/history` | Audit-backed change history |
| `POST /api/policies/evaluate` | Evaluate a stored alert (`alert_id` UUID or Wazuh ID, optional `incident_id`); client-supplied alert fields are never trusted |
| `GET /api/policies/evaluations` | Past decisions with filters (`alert_id`, `incident_id`, `policy_id`, `decision_type`, `execution_status`) |
| `GET /api/policies/evaluations/{id}` | One decision with full explanation |
| `PATCH /api/policies/decisions/{id}/approve` | Approve a pending-approval decision (admin; still not executed) |
| `PATCH /api/policies/decisions/{id}/reject` | Reject a pending-approval decision (admin) |

Every policy change and evaluation is audit-logged
(`policy.created/updated/enabled/disabled/deleted/evaluated/decision_approved/decision_rejected`).

## Automated evaluation

Set `POLICY_AUTO_EVALUATION_ENABLED=true` to evaluate each **newly inserted**
alert after its ingestion batch commits (same Phase 5 pipeline; no second
ingestion path). Dedupe prevents repeat decisions per alert/policy version.
A failing evaluation is rolled back to its own savepoint, audit-logged as
`policy.evaluation_failed`, and never stops ingestion. Default is `false`.

## Database migration

Revision `d7f1a9c3b508` (from `c6e8b3d5a729`):

- `policies`: expanded `action_type` check (`block_ip`, `unblock_ip`,
  `log_only`, `ignore`, `create_incident`); adds `priority` (default 100),
  `policy_category`, `conditions` (JSONB), `excluded_source_ips`,
  `excluded_destination_ips` (JSONB), `cooldown_seconds`, `version`
  (default 1), `last_triggered_at`.
- `response_actions`: makes `incident_id`/`target_ip` nullable, adds
  `policy_evaluation` action type and decision execution statuses
  (`pending_approval`, `approved`, `rejected`, `not_applicable`), plus
  `policy_id`, `alert_id`, `decision_type`, `reason`,
  `evaluation_details` (JSONB) and unique `dedupe_key`.

Downgrade restores the previous constraints (delete `policy_evaluation`
rows with NULL incident/target first). The suite applies migrations to the
disposable `_test` database automatically.

> **Manual step requiring approval:** apply to the development database with
> `python -m alembic upgrade head` from `backend/` (approved and applied
> during Phase 7 live verification).

## Frontend

`/policies` shows policy statistics, an evaluate-alert panel, create form
(admin), filters, the policy table (enable/disable, soft-delete), and recent
evaluations with approve/reject actions. `/policies/{id}` shows the policy,
edit form, change history and recent decisions. Mutations use
CSRF-protected BFF routes; decisions are always labelled dry-run.

## Testing

```powershell
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<pw>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest tests/test_policies.py -q
```

Coverage: condition validation (unknown keys, bad IPs/CIDRs, ranges),
matcher semantics and missing-field safety, protected-IP rules and config
fail-fast, priority/conflict/exclusion/threshold/cooldown evaluation,
approval lifecycle, CRUD RBAC + versioning + soft delete + history,
evaluation API + dedupe idempotency, auto-evaluation on ingestion
(enabled/disabled), and invalid stored conditions not breaking evaluation.

## Known limitations

- Decisions are recommendations only; execution (firewall) is a later phase.
- `CREATE_INCIDENT` decisions do not auto-create incidents in Phase 7.
- Threshold counting is same rule + same source IP within the window.
- Cooldowns are evaluated against wall-clock evaluation time.
- Approval only marks a decision `approved`; a later phase must still
  execute (or re-check) it, ideally re-validating protection at that time.
