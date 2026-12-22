# Database Architecture

Phase 2 adds the persistent security data model for the Automated Incident Response
System. The schema is defined with SQLAlchemy 2.x typed models and applied with Alembic
migrations to PostgreSQL 18.

Authentication, Wazuh ingestion, firewall execution and automated response are **not**
implemented in this phase. The tables and contracts exist so those features can be added
without another schema rewrite.

## Design principles

- **PostgreSQL only.** `UUID`, `JSONB` and `INET` are used deliberately instead of portable
  string stand-ins.
- **Least privilege.** The application connects with a dedicated non-superuser role; the
  configuration rejects `postgres` as `DATABASE_URL` username.
- **History is preserved.** Deleting a user or incident must not silently erase audit,
  response or block records. Foreign keys use `SET NULL` or `RESTRICT`, never a cascade that
  destroys security evidence.
- **UTC everywhere.** All timestamps are `TIMESTAMP WITH TIME ZONE`; the backend connection
  sets `timezone=UTC` so returned values are consistent.
- **Validated input at two layers.** Pydantic rejects malformed addresses, ports, enums and
  timelines; PostgreSQL `INET` and check constraints remain the final enforcement.
- **Idempotent migrations.** Schema changes are applied with `alembic upgrade head`; the
  application never calls `Base.metadata.create_all()` at startup.

## Entity overview

```text
roles ──< user_roles >── users
                            │
          ┌─────────────────┼──────────────────┬─────────────────┐
          │                 │                  │                 │
      incidents        audit_logs         policies      response_actions
          │                                                  │
          ├──< incident_alerts >── alerts                    │
          ├──< response_actions ───────────────────────────────┘
          └──< blocked_ips
```

## Tables

### `roles`

Reference roles for future authorization.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK, `gen_random_uuid()` |
| `name` | `VARCHAR(64)` | Unique, required |
| `description` | `TEXT` | Nullable |
| `created_at` | `TIMESTAMPTZ` | Defaults to `now()` |

Default rows can be seeded with `python -m app.db.init_db`: `administrator`, `analyst`,
`viewer`. Seeding is idempotent and creates no users or credentials.

### `users`

Analyst/administrator identities. Only a pre-computed password hash is stored; no plaintext
password column exists. Authentication is out of scope for Phase 2.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK, `gen_random_uuid()` |
| `username` | `VARCHAR(64)` | Unique, required |
| `email` | `VARCHAR(320)` | Unique, required |
| `hashed_password` | `VARCHAR(255)` | Required |
| `is_active` | `BOOLEAN` | Default `true` |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | Defaults to `now()` |

### `user_roles`

Many-to-many link between users and roles. Composite PK `(user_id, role_id)`; both foreign
keys cascade only the link row. Index: `ix_user_roles_role_id`.

### `alerts`

Normalized security alerts. The original Wazuh/Suricata/Nginx payload stays in `raw_alert`.

| Column group | Columns | Notes |
|---|---|---|
| Identity | `id`, `wazuh_alert_id` | UUID PK; Wazuh ID unique when present |
| Detection | `rule_id`, `rule_level`, `rule_description`, `decoder_name` | Rule level `0–15` |
| Network | `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol` | IPs are `INET`; ports `0–65535` |
| Source | `agent_name`, `manager_name`, `alert_timestamp` | Timestamp required |
| Payload | `raw_alert` | `JSONB`, default `{}` |
| Workflow | `status` | `new`, `acknowledged`, `triaged`, `closed`, `false_positive` |
| Audit | `created_at` | Defaults to `now()` |

Indexes: alert timestamp, rule level, source/destination IP, status, decoder name, and a GIN
index on `raw_alert` for containment queries.

Duplicate prevention:

- `uq_alerts_wazuh_alert_id` rejects a second row with the same Wazuh alert identifier.
- Alert rows are never deduplicated by network tuple alone, because distinct detections can
  legitimately share endpoints.

### `incidents`

Analyst-facing investigations.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `title` | `VARCHAR(255)` | Required |
| `description` | `TEXT` | Nullable |
| `severity` | `VARCHAR(16)` | `low`, `medium`, `high`, `critical` |
| `status` | `VARCHAR(32)` | `open`, `investigating`, `contained`, `resolved`, `closed` |
| `source_ip` | `INET` | Nullable |
| `incident_type` | `VARCHAR(64)` | Default `unknown` |
| `assigned_user_id` | `UUID` → `users.id` | `ON DELETE SET NULL` |
| `first_seen`, `last_seen` | `TIMESTAMPTZ` | Defaults to `now()` |
| `resolved_at` | `TIMESTAMPTZ` | Nullable |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | Defaults to `now()` |

Indexes: status, severity, source IP, first seen, assignee.

### `incident_alerts`

Many-to-many link between incidents and alerts, with `linked_at` audit metadata. Composite
PK `(incident_id, alert_id)`; deleting an incident or alert removes only the link row, not
the other record. Index: `ix_incident_alerts_alert_id`.

### `blocked_ips`

Audit-friendly block records. This table never executes firewall commands.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ip_address` | `INET` | Required |
| `reason` | `TEXT` | Required |
| `source` | `VARCHAR(32)` | `manual`, `automatic`, `policy` |
| `status` | `VARCHAR(32)` | `active`, `expired`, `unblocked` |
| `incident_id` | `UUID` → `incidents.id` | `ON DELETE RESTRICT`, nullable |
| `blocked_at`, `expires_at`, `unblocked_at` | `TIMESTAMPTZ` | `expires_at > blocked_at` when present |
| `created_at` | `TIMESTAMPTZ` | Defaults to `now()` |

Duplicate prevention: partial unique index `uq_blocked_ips_active_ip` on `ip_address WHERE
status = 'active'` allows at most one active block per IP while retaining historical rows.
Other indexes: IP address, status, expiry, incident.

### `response_actions`

Request/result log for future firewall actions. It does not grant infrastructure access.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `incident_id` | `UUID` → `incidents.id` | Required, `ON DELETE RESTRICT` |
| `action_type` | `VARCHAR(32)` | `block_ip`, `unblock_ip` |
| `target_ip` | `INET` | Required |
| `execution_status` | `VARCHAR(32)` | `pending`, `running`, `succeeded`, `failed`, `skipped` |
| `execution_mode` | `VARCHAR(32)` | `manual`, `automatic`, `dry_run` |
| `requested_by` | `UUID` → `users.id` | `ON DELETE SET NULL` |
| `executed_at`, `completed_at` | `TIMESTAMPTZ` | Nullable |
| `result`, `error_message` | `TEXT` | Nullable |
| `request_id` | `VARCHAR(64)` | Correlation ID, nullable |
| `created_at` | `TIMESTAMPTZ` | Defaults to `now()` |

Indexes: incident, requester, execution status, created time.

### `policies`

Declarative thresholds for the future policy engine. No row is evaluated in Phase 2.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(128)` | Unique |
| `description` | `TEXT` | Nullable |
| `severity_threshold` | `SMALLINT` | `0–15` |
| `max_alert_count` | `INTEGER` | `>= 1` |
| `time_window_seconds` | `INTEGER` | `>= 1` |
| `action_type` | `VARCHAR(32)` | `block_ip`, `unblock_ip` |
| `is_enabled` | `BOOLEAN` | Default `false` |
| `requires_approval` | `BOOLEAN` | Default `true` |
| `created_by` | `UUID` → `users.id` | `ON DELETE SET NULL` |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | Defaults to `now()` |

### `audit_logs`

Append-oriented record of security-relevant operations.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `user_id` | `UUID` → `users.id` | `ON DELETE SET NULL` |
| `action` | `VARCHAR(128)` | Required |
| `resource_type` | `VARCHAR(64)` | Required |
| `resource_id` | `VARCHAR(128)` | Nullable |
| `ip_address` | `INET` | Nullable |
| `details` | `JSONB` | Nullable |
| `created_at` | `TIMESTAMPTZ` | Defaults to `now()` |

Indexes: created time, user, action, `(resource_type, resource_id)`.

### `system_status`

Latest known status of each platform/infrastructure component.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `component_name` | `VARCHAR(64)` | Unique |
| `status` | `VARCHAR(32)` | `ok`, `degraded`, `unavailable`, `unknown` |
| `last_checked` | `TIMESTAMPTZ` | Defaults to `now()` |
| `details` | `JSONB` | Nullable |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | Defaults to `now()` |

## Relationship and deletion rules

| Relationship | Cardinality | Foreign key action | History impact |
|---|---|---|---|
| user ↔ role | many-to-many (`user_roles`) | `CASCADE` on link only | Removing a user/role removes links, not the peer |
| user → incident (assignee) | 1:N | `SET NULL` | Incident survives; becomes unassigned |
| user → audit log | 1:N | `SET NULL` | Audit entry survives with no actor link |
| user → policy (creator) | 1:N | `SET NULL` | Policy survives |
| user → response action (requester) | 1:N | `SET NULL` | Response log survives |
| incident ↔ alert | many-to-many (`incident_alerts`) | `CASCADE` on link only | Deleting one side does not delete alerts/incidents through this link |
| incident → response action | 1:N | `RESTRICT` | Incident with actions cannot be deleted |
| incident → blocked IP | 1:N | `RESTRICT` | Incident with block records cannot be deleted |

Consequences:

- There is no cascade path that deletes audit logs, response actions or blocked IP records
  when a user or incident is removed.
- To retire an incident, use status fields instead of deletion once dependent records exist.
- Users referenced by incidents are unassigned automatically, not deleted.

## Database constraints

Named check constraints enforce domain correctness at the database layer:

- `alerts`: rule level `0–15`, ports `0–65535`, valid status.
- `incidents`: valid severity and status.
- `blocked_ips`: valid source/status and `expires_at > blocked_at`.
- `response_actions`: valid action type, execution status and execution mode.
- `policies`: severity `0–15`, positive alert count and time window, valid action type.
- `system_status`: valid component status.

IP columns use PostgreSQL `INET`, which rejects malformed IPv4/IPv6 text and stores the
address family correctly. Pydantic request schemas use `IPvAnyAddress` for early rejection.

All application queries use SQLAlchemy expression language or bound parameters; no query is
built by string concatenation of user input.

## Migrations

- Configuration: `backend/alembic.ini` and `backend/alembic/env.py`.
- The URL is read from `DATABASE_URL` through application settings; it is not stored in
  `alembic.ini`.
- Initial revision: `d33b2a9756ae` (`initial phase 2 schema`).

Commands, from `backend/`:

```powershell
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"
```

Review every autogenerated migration before applying it. Downgrading is available but is a
destructive operation; request approval before running it against a database that contains
real security history.

## Database health API

`GET /api/system/database-health` runs `SELECT current_database()` on the application
connection.

Successful response (`200`):

```json
{
  "status": "connected",
  "database": "automated_incident_response"
}
```

Unavailable response (`503`), using the shared error envelope:

```json
{
  "error": {
    "code": "database_unavailable",
    "message": "Database is unavailable.",
    "details": null,
    "request_id": "…"
  }
}
```

The endpoint never returns the connection URL, user, password, SQL text or driver exception.
Details stay in server-side logs.

## Verification

- PostgreSQL integration tests run only when `TEST_DATABASE_URL` is set, and refuse any
  database whose name does not end in `_test` or any connection using the `postgres` role.
- Each integration test rolls back its outer transaction, so fixtures do not persist.
- The test suite covers table creation, UUID/timestamp defaults, many-to-many links,
  duplicate prevention, check constraints, valid IPv4/IPv6 storage, restricted deletion and
  audit-history preservation.
