# Implementation phases (1–16) + SOC dashboard

All planned phases are delivered. A Windows-hosted control plane (FastAPI + PostgreSQL +
Next.js) monitors an Ubuntu VM (Wazuh, Suricata, Nginx, UFW, SSH), with authorized attack
simulation from Kali. This is the single short phase list; use the root `PROJECT_SUMMARY.md`
for the full audit and `docs/` for per-feature detail.

## Step-by-step phases

1. **Foundation** — repo layout, FastAPI/Next.js skeletons, settings, logging, health checks, conventions.
2. **Database** — PostgreSQL schema, SQLAlchemy 2.x models, Alembic migrations.
3. **Auth & RBAC** — Argon2id passwords, JWT/HttpOnly cookies, CSRF, four roles enforced server-side.
4. **Wazuh integration** — TLS-verified Manager/Indexer clients, backend-only credentials, read-only APIs.
5. **Alert ingestion** — validate → normalize → dedupe → store, per-page commits, persisted run stats.
6. **Incident management** — lifecycle, alert linking, assignment, notes, audit timeline, statistics.
7. **Policy engine** — decision-only conditions/priority/cooldown, recorded approve/reject, never executes.
8. **Firewall integration** — key-only SSH to an allow-listed Ubuntu helper, dry-run-first, protected IPs.
9. **Response engine** — gated `dry_run`/`approval_required`/`auto_block`, approvals, block expiry sweep.
10. **SOC dashboard** — light-theme enterprise UI (dark toggle retained), charts, alerts/incidents/firewall/policies/response/audit pages.
11. **Investigation & threat intel** — extended lifecycle, notes/evidence, merged timeline, local indicators.
12. **Reports & analytics** — range-synced KPIs/charts, CSV/PDF exports, audit-backed history.
13. **Notifications** — persisted in-app events, dedupe/storm caps, and preferences; email delivery has been removed.
14. **Security testing** — dry-run/protected-IP checks, simulated end-to-end pipeline, authorized Kali probes.
15. **Continuous monitoring** — scheduled Wazuh sync with tunnel probe, backoff, advisory lock, runtime controls (**off by default**).
16. **Workflow completion** — VirusTotal reputation (threshold 3, cached, **live-enabled**), analyst IP whitelist (suppress-only, `/whitelist` UI), Telegram delivery + audit (**live-enabled, test sent**), deterministic incident correlation (enabled), enriched response decisions/history. New SOC pages: `/network`, `/web-security`, `/tools`, `/telegram`; overview ranges 15m/1h/24h/7d.

## Verification and safety (2026-12-10)

- Backend: **227 tests passed**; frontend: lint, typecheck and production build pass (39 routes).
- Alembic head `e2b4c6d8f901`; Phase 16 migration is additive only.
- Response mode `dry_run` (AUTO_BLOCK off; briefly enabled at explicit user request, then restored); firewall probing enabled with dry-run on in backend **and** Ubuntu helper; no real UFW block/unblock performed. One approved UFW rule exists: SSH (`22/tcp`) from Kali `192.168.1.22` only.
- VirusTotal and Telegram are live-enabled with credentials only in the gitignored backend `.env`; both verified with real calls (VT lookups, Telegram test delivery `sent`).
- Secrets live only in the gitignored backend `.env` and restricted key files — never in code, logs or API responses. No Shuffle/SOAR is installed; FastAPI is the orchestrator (verdict: mostly compliant).

See `README.md` for quick start; architecture, API, database and feature guides live in `docs/`.
