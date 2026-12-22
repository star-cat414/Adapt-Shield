# Response policy guide (Phases 7 + 9)

How to author policies that the automated response engine can act on safely.
Policy *decisions* are Phase 7 (`docs/policy-engine.md`); this guide covers
choosing actions, durations and approvals for Phase 9 execution.

## Choosing an action

| `action_type` | Decision produced | Phase 9 meaning |
|---|---|---|
| `block_ip` | `recommend_block` (or `require_approval`) | Temporary block of the alert source IP when gates allow |
| `unblock_ip` | `recommend_unblock` (or `require_approval`) | Verified removal of a project-managed block |
| `log_only` | `log_only` | Record only; never executes |
| `ignore` | `ignore` | Explicit suppression (also wins conflicts by priority design) |
| `create_incident` | `create_incident` | Recommendation only; incidents are still created manually (Phase 6) |

## Safe defaults for auto-blocking

Auto-block is intentionally conservative. Recommended starting policy shape:

- `rule.min_level` ≥ 10 (or specific high-confidence rule IDs),
- `threshold.count` ≥ 3–5 with a 300s window (never act on a single event),
- `requires_approval = true` until the rule has proven itself in dry-run,
- `block_duration_seconds` set explicitly (e.g. 900–3600) so every auto-block self-expires,
- excluded source/destination ranges for scanners you expect (lab Kali ranges,
  health checks, uptime monitors),
- `priority`: explicit `ignore` policies for known-benign sources should sit
  **above** block policies so they win deterministically.

Never rely on a single low-severity alert, a single port scan, or an alert
without a valid source IP — the engine refuses all three by design
(conditions fail safely in the matcher; missing/protected IPs suppress
block intents).

## Approvals

Two independent approval sources, both fail-closed:

1. **Policy-level** `requires_approval=true` — always stops at
   `pending_approval`, even in `auto_block` mode.
2. **Global mode** `approval_required` — converts every block/unblock
   recommendation into a pending approval.

Approvers are Operators/Administrators (`firewall:execute`). Approval
records `approved_by_id`/`approved_at`; execution still requires the Phase 8
environment gates, and the Ubuntu helper's own dry-run/allowlist gates.

## Expiration

- Per-policy `block_duration_seconds` (0 = no automatic expiry) overrides
  `RESPONSE_DEFAULT_BLOCK_SECONDS` (default 900).
- The scheduler sweep unblocks only expired, project-managed rules and
  verifies the result; failures stay active and retry with backoff.
- Manual unblock (Firewall page / API) remains available at any time and is
  the correct override for false positives.

## Protected addresses

Built-in protections (loopback, unspecified, multicast, broadcast,
link-local) plus `PROTECTED_IPS`/`PROTECTED_CIDRS` from the environment.
Add at minimum your Windows SOC host and Ubuntu management addresses there.
The Ubuntu helper additionally enforces its own protected list and exact-IP
allowlist — a target must pass both layers to be blocked in live mode.

## Tuning workflow

1. Start in `dry_run` mode; let policies evaluate for a representative
   period and review decisions (`GET /api/response/actions`,
   `/api/policies/evaluations`).
2. Move to `approval_required`; approve/reject and watch for false positives.
3. Only then consider `auto_block` for narrow, high-confidence policies —
   keep `requires_approval` on anything destructive or broad.
4. Review expiring-blocks and failed actions daily during rollout;
   disable immediately with `POST /api/response/disable-auto-block` if
   behaviour looks wrong.
