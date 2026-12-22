# Architecture

## Scope delivered so far

Phase 1 established the Windows-hosted SOC control plane:

- A FastAPI application with configuration, logging, error handling and a health endpoint.
- A Next.js dashboard foundation that talks to FastAPI over REST.
- PostgreSQL connection configuration using SQLAlchemy 2.x.
- Documentation and repository rules for later phases.

Phase 2 adds the persistent PostgreSQL security schema:

- SQLAlchemy 2.x models and Pydantic v2 contracts for users, roles, alerts, incidents,
  blocked IPs, response actions, policies, audit logs and system status.
- Versioned Alembic migrations and a dedicated database-health endpoint.

No Wazuh integration, authentication, SSH execution, firewall mutation or automated response
is present yet.

## Logical architecture

```text
┌──────────────────────────── Windows 11 host ────────────────────────────┐
│                                                                          │
│  Browser                                                                 │
│     │ HTTPS/HTTP (development)                                            │
│     ▼                                                                    │
│  Next.js + TypeScript + Tailwind                                         │
│     │ REST only                                                          │
│     ▼                                                                    │
│  FastAPI (/api) ────────────────► PostgreSQL 18                          │
│     │                                                                    │
│     ├── (later phase) Wazuh Server API :55000                            │
│     ├── (later phase) Wazuh Indexer API :9200                            │
│     └── (later phase) restricted SSH firewall helper                     │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
                              │ restricted network
                              ▼
┌──────────────────────── Ubuntu Server VM ────────────────────────────────┐
│ Wazuh Manager / Indexer / Dashboard · Suricata · Nginx · UFW · SSH       │
└──────────────────────────────────────────────────────────────────────────┘
                              ▲
                              │ simulated attacks
┌──────────────────────── Kali Linux VM ───────────────────────────────────┐
└──────────────────────────────────────────────────────────────────────────┘
```

## Component responsibilities

| Component | Responsibility | Must not |
|---|---|---|
| Next.js | SOC UI, navigation, presentation, calls FastAPI REST endpoints | Hold infrastructure credentials; call Wazuh/PostgreSQL/SSH directly |
| FastAPI | API boundary, validation, orchestration, integration and response policy | Expose secrets or arbitrary infrastructure access |
| PostgreSQL | Durable platform data: alerts, incidents, policies, audit records | Be reachable directly from the browser |
| Wazuh | Security telemetry, alerts, agents and indices | Be queried directly by the frontend |
| Ubuntu helper | Narrow, allow-listed firewall operations | Accept arbitrary shell commands or broad sudo rights |
| Kali VM | Controlled attack simulation | Be part of the production control path |

## Backend layering

```text
app/main.py                 FastAPI app factory, middleware, routers, exception handlers
app/core/                   Settings, logging, middleware, application errors
app/api/routes/             HTTP route handlers (thin)
app/schemas/                Pydantic request/response models
app/services/               Business logic and orchestration
app/integrations/           External clients (Wazuh, SSH helper) added in later phases
app/models/                 SQLAlchemy ORM models
app/db/                     Engine, sessions and declarative base
app/utils/                  Small shared helpers
```

Route handlers should not contain integration-specific protocol details. External systems
belong behind typed clients in `app/integrations/` and service functions.

## API conventions

- Base prefix: `/api`
- Current endpoints:
  - `GET /api/system/health`
  - `GET /api/system/database-health`
- Documentation: `/docs` (Swagger UI) and `/redoc`
- Errors use a consistent envelope:

```json
{
  "error": {
    "code": "http_error",
    "message": "Not Found",
    "details": null,
    "request_id": "9fb5c5366a6a4d5eb4e4d3c7d0bfd8a3"
  }
}
```

Every response carries `X-Request-ID`; clients may supply one for correlation.

## Health endpoint semantics

`GET /api/system/health` is a lightweight liveness/status endpoint. It returns HTTP 200 when
the API process is available. The `status` field is `degraded` when PostgreSQL cannot be
reached. Component details never include credentials or raw database errors.

`GET /api/system/database-health` is a focused dependency check. It returns HTTP 200 with
`{"status": "connected", "database": "<name>"}` when PostgreSQL answers
`SELECT current_database()`. When it does not, the endpoint returns HTTP 503 with the shared
error envelope and the code `database_unavailable`; connection strings, users, SQL and driver
exceptions remain server-side.

Other dependency-specific health checks can be added when the integration phases introduce
Wazuh or the restricted firewall helper.

## Data and security direction

- Use SQLAlchemy 2.x sessions with `pool_pre_ping`, bounded connection pools and UTC sessions.
- Apply schema changes with Alembic; do not use `Base.metadata.create_all()` as the migration
  strategy.
- Preserve audit and response history with `SET NULL`/`RESTRICT` foreign keys rather than
  cascading deletion.
- Keep database, Wazuh and SSH credentials server-side only.
- Use allow-listed CORS origins.
- Enforce authentication before exposing operational endpoints in a later phase.
- Audit every future firewall or automated-response action.

## Automated response direction (Phases 7–9)

The response stack is deliberately layered so each phase can be verified independently:

```text
Phase 5 ingestion ──► Phase 7 policy evaluation (dry-run decisions, explained)
                   ──► Phase 9 response engine (mode: dry_run | approval_required | auto_block)
                   ──► Phase 8 firewall_service (protected/duplicate/verify checks)
                   ──► restricted Ubuntu helper over key-verified SSH ──► UFW
```

- FastAPI is the only response controller; Next.js only calls FastAPI APIs.
- The system always starts in `dry_run`; `auto_block` requires explicit
  administrator configuration and additionally passes every Phase 8
  environment gate (enabled + not dry-run + SSH configured) plus the
  helper's own dry-run/allowlist gates. Execution fails closed on any doubt.
- Temporary blocks carry `expires_at`; the in-process scheduler sweeps
  expirations and unblocks only project-managed rules with verification,
  retaining records on failure for retry. See
  `docs/automated-response-workflow.md` and `docs/project-summary.md`.

## SOC dashboard (Phase 10)

The Next.js console is a presentation layer only: server components read
through typed FastAPI services, mutations go through CSRF-protected BFF
routes, and the browser never holds infrastructure credentials. Dashboard
aggregates come from the read-only `GET /api/dashboard/overview` endpoint
and audit history from `GET /api/audit-logs`; charts (Recharts) render only
real API data. The design system is token-based (`src/app/globals.css`)
with dark/light themes, a collapsible sidebar, global search, notification
panel and profile menu. See `docs/frontend-guide.md`.

## Investigation & threat intelligence (Phase 11)

Analyst investigation reuses the Phase 6 incident workspace: lifecycle extended with
`contained`/`false_positive` (explanation required, admin-only reopen) and an
`informational` severity tier, evidence references (`incident_evidence`, validated
metadata only — no file uploads), note kinds with author/admin editing, and a merged
timeline (audit events + associated alerts + linked response actions). IP investigation
(`GET /api/investigation/ip`) reads only locally stored telemetry; threat indicators
(`threat_indicators`) are manual or telemetry-derived with no external providers and no
lab data leaving the system. Investigation pages never execute firewall actions —
responses remain exclusively with the Phase 9 engine.
