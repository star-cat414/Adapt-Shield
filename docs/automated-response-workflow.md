# Automated response workflow (Phase 9)

FastAPI is the central response controller. Ubuntu UFW (via the restricted
helper over key-verified SSH) is the only executor. The browser never
executes anything.

```text
New ingested alert (Phase 5)
  → Phase 7 policy evaluation (deterministic, explainable decision)
  → Phase 9 response mode application
      ├─ DRY_RUN            → simulated record only
      ├─ APPROVAL_REQUIRED  → pending_approval ──approve──┐
      └─ AUTO_BLOCK         → execute when every gate allows
  → Phase 8 firewall_service (protected-IP, duplicate, verify-after-change)
  → ResponseAction + BlockedIP history + audit events
  → (temporary blocks) scheduler expiration sweep → verified unblock
```

## Modes

| Mode | Behaviour |
|---|---|
| `dry_run` (default, always at fresh start) | Decisions are recorded with `response_mode=dry_run` and `simulated=true`; **no firewall call is made**. |
| `approval_required` | Block/unblock intents become (or stay) `require_approval` decisions in `pending_approval`. Execution happens only through the approve endpoints after an authorized approval. |
| `auto_block` | Intents execute immediately **only if** every gate passes (below). A policy with `requires_approval=true` still stops at pending approval in this mode. |

Mode is administrator runtime configuration persisted in `system_status`
(component `response-engine`), read at every application. It starts at
`dry_run` when unset and is never enabled automatically by deployment.
`POST /api/response/enable-auto-block` sets `auto_block`;
`POST /api/response/disable-auto-block` immediately returns to `dry_run`;
`PATCH /api/response/config` sets any mode. All three require
`policies:manage` (Administrator) and are audit-logged.

## Execution gates (all must pass, fail-closed)

1. Response mode permits execution (`auto_block`, or approved decision).
2. Policy-level `requires_approval` satisfied.
3. Protected-IP recheck (built-in loopback/unspecified/multicast/broadcast/
   link-local + `PROTECTED_IPS`/`PROTECTED_CIDRS`) — private IPs are **not**
   rejected wholesale (lab networks use them); only explicit protections apply.
4. Phase 8 environment gates: `UBUNTU_FIREWALL_ENABLED=true`, SSH configured,
   and `UBUNTU_FIREWALL_DRY_RUN=false`.
5. The Ubuntu helper's own gates (its `dry_run` flag and exact-IP allowlist).

If any gate fails, the decision records `execution_suppressed` (or a failed
execution action) with the reason — nothing is silently executed or marked
successful. Firewall verification failure after a helper call also fails
closed and is recorded; the block record is only marked active after
verified success, and never marked unblocked on failure.

## Workflow detail

1. Alert ingested (Phase 5, per-batch commit).
2. If `POLICY_AUTO_EVALUATION_ENABLED`, the Phase 7 evaluator runs; the
   resulting decision is passed to `response_engine.apply_decision`.
   (Inspect/already-processed alerts are deduplicated by the evaluator's
   dedupe key and the `blocked_ips` active-IP partial unique index.)
3. Mode application:
   - `dry_run`: decision annotated simulated; no SSH/firewall call.
   - `approval_required` or policy-required approval: decision becomes/stays
     `require_approval` + `pending_approval` (approver fields empty).
   - `auto_block` (+ gates): executes via `firewall_service.block_ip` /
     `unblock_ip` with a temporary expiry (policy `block_duration_seconds`
     or `RESPONSE_DEFAULT_BLOCK_SECONDS`), verified against live UFW status.
4. Approval (`POST /api/response/actions/{id}/approve`, Operator/Admin):
   records `approved_by_id`/`approved_at`, then executes under the same
   gates; if gates are closed the decision stays `approved` but unexecuted
   with `execution_suppressed` recorded. Rejection records `rejected`.
5. Expiration sweep (scheduler, `RESPONSE_EXPIRATION_POLL_SECONDS`):
   active blocks past `expires_at` are unblocked through the Phase 8
   service (project-managed rules only, verified). Failures keep the record
   active for retry with a 5-minute backoff between attempts; successes mark
   the record `unblocked`. `POST /api/response/actions/{id}/retry-unblock`
   retries manually from any block action for that IP.
6. Every step writes `response_actions` rows and audit events
   (`response.config_changed`, `response.approved/rejected/executed/
   execution_failed`, plus Phase 8 `firewall.*` events).

Incident status is **not** auto-changed by responses: blocking is a
containment action recorded on the incident's timeline via response-action
history, while the Phase 6 lifecycle remains analyst-driven.

## Failure behaviour

- Policy evaluation failure → no execution (decision suppressed/failed).
- Database persistence failure → the firewall service raises before/at
  flush boundaries; execution is never reported successful without a
  committed/verified record.
- SSH/helper/verification failure → failed action recorded, block record
  not marked active (or not marked unblocked), error category surfaced.
- AUTO_BLOCK can be disabled immediately via the disable endpoint or by
  setting `UBUNTU_FIREWALL_ENABLED=false` / `UBUNTU_FIREWALL_DRY_RUN=true`.

## Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| Response mode (DB, admin API) | `dry_run` | `dry_run` / `approval_required` / `auto_block` |
| `RESPONSE_DEFAULT_BLOCK_SECONDS` | `900` | Default temporary-block duration (per-policy override exists) |
| `RESPONSE_EXPIRATION_POLL_SECONDS` | `60` | Expiration sweep interval in the existing single-process scheduler |
| `POLICY_AUTO_EVALUATION_ENABLED` | `false` | Evaluate newly ingested alerts (Phase 7 hook) |
| `UBUNTU_FIREWALL_ENABLED` | `false` | Phase 8 master enable |
| `UBUNTU_FIREWALL_DRY_RUN` | `true` | Phase 8 backend simulation gate |
| `PROTECTED_IPS` / `PROTECTED_CIDRS` | empty | Additional never-block targets (validate at startup) |

See `docs/response-policy-guide.md` for policy authoring guidance and
`docs/project-summary.md` for the consolidated verification summary.
