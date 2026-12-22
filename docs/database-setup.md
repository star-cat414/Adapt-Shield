# PostgreSQL Setup

Phase 2 uses PostgreSQL 18 with a dedicated least-privilege application role, SQLAlchemy
2.x models and Alembic migrations. A local PostgreSQL 18.3 service is expected on
`localhost:5432`.

Do not use the `postgres` superuser as `DATABASE_URL`. The backend rejects that username at
configuration load time.

## Current Windows environment

- PostgreSQL 18.3 service: `postgresql-x64-18`
- Binaries: `C:\Program Files\PostgreSQL\18\bin`
- Authentication: `scram-sha-256`
- Port: `5432`

The PostgreSQL `bin` directory is not on `PATH`; invoke `psql.exe` with its full path or add
it to the user `PATH` manually.

## 1. Create the least-privilege role and database

Open `psql` as the existing superuser. It will prompt for the superuser password:

```powershell
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -h localhost -U postgres -d postgres
```

Choose a strong, unique application password locally and run:

```sql
CREATE ROLE air_user LOGIN PASSWORD '<STRONG_APP_PASSWORD>'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

CREATE DATABASE automated_incident_response
    OWNER air_user
    ENCODING 'UTF8'
    TEMPLATE template0;

REVOKE ALL ON DATABASE automated_incident_response FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE automated_incident_response TO air_user;
```

If the role already exists from Phase 1, update it instead of creating a duplicate:

```sql
ALTER ROLE air_user WITH LOGIN PASSWORD '<STRONG_APP_PASSWORD>'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
```

Exit with `\q`. Never save the real password in this repository, documentation, shell
history, or source control.

## 2. Configure the backend

From `backend/`:

```powershell
Copy-Item .env.example .env
```

Edit `backend/.env` and set the URL-safe application password:

```dotenv
DATABASE_URL=postgresql+psycopg://air_user:<APP_PASSWORD>@localhost:5432/automated_incident_response
```

If the password contains URL-reserved characters such as `@`, `:`, `/`, `?`, `#` or `%`,
percent-encode them in the URL. The driver must remain `postgresql+psycopg://`.

Confirm that Git ignores the file:

```powershell
git check-ignore backend/.env
```

## 3. Apply migrations

From `backend/`, with the virtual environment active:

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Verify the active revision:

```powershell
.\.venv\Scripts\python.exe -m alembic current
```

Expected output includes `b7c1e4f2a9d0 (head)` once Phases 2 and 3 are applied. Phase 3 adds
the case-insensitive identity indexes; Phase 4 adds no migration because the existing `alerts`
table already enforces a unique `wazuh_alert_id`. The migrations create:

`users`, `roles`, `user_roles`, `alerts`, `incidents`, `incident_alerts`, `blocked_ips`,
`response_actions`, `policies`, `audit_logs`, `system_status`, and `alembic_version`.

Do not use `Base.metadata.create_all()` as the production migration strategy.

## 4. Optionally seed reference roles

The seed script is idempotent and creates role names/descriptions only. It never creates
users, passwords or tokens.

```powershell
.\.venv\Scripts\python.exe -m app.db.init_db
```

Expected: `Created roles: administrator, analyst, viewer` on the first run, then
`Default roles already exist; nothing to do.`

## 5. Verify through the API

Start FastAPI:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Check the general health endpoint:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/system/health | ConvertTo-Json -Depth 5
```

A successful connection reports:

```json
{
  "status": "ok",
  "components": {
    "api": { "status": "ok" },
    "database": { "status": "ok", "latency_ms": 1.2 }
  }
}
```

Check the dedicated database-health endpoint:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/system/database-health | ConvertTo-Json
```

Expected:

```json
{
  "status": "connected",
  "database": "automated_incident_response"
}
```

If PostgreSQL is unreachable, the API still starts and reports `"status": "degraded"` with
`"database": { "status": "unavailable" }`. The database-health endpoint returns HTTP `503`
with the safe `database_unavailable` error envelope. Check the `DATABASE_URL`, PostgreSQL
service state and authentication without exposing the password in logs.

## 6. Run PostgreSQL integration tests

Unit tests do not need a database. Integration tests are skipped unless `TEST_DATABASE_URL`
is set. Use a disposable database, never production or shared data.

Create a test database on the same local instance (owner can be the same application role):

```sql
CREATE DATABASE automated_incident_response_test
    OWNER air_user
    ENCODING 'UTF8'
    TEMPLATE template0;
REVOKE ALL ON DATABASE automated_incident_response_test FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE automated_incident_response_test TO air_user;
```

Run the suite from `backend/`:

```powershell
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<APP_PASSWORD>@localhost:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q
```

Safety rules enforced by the test suite:

- The URL must use `postgresql+psycopg://`.
- The database name must end with `_test`.
- The username must not be `postgres`.
- Each test runs in an outer transaction that is rolled back.

The fixture applies `alembic upgrade head` before connecting. Do not point
`TEST_DATABASE_URL` at a database whose data you need to keep.

## Troubleshooting

| Symptom | Check |
|---|---|
| `database_unavailable` / HTTP 503 | PostgreSQL service running, host/port correct, role has `CONNECT` |
| `password authentication failed` | URL-encoded password, role password updated with `ALTER ROLE` |
| `permission denied for schema public` | Database is owned by the application role; re-create with `OWNER air_user` |
| `relation ... does not exist` | Run `alembic upgrade head` |
| `Can't locate revision` | Run commands from `backend/`; verify `alembic/versions/` is present |
| `DATABASE_URL must not use the PostgreSQL superuser account` | Use `air_user`, not `postgres` |
| Integration tests skipped | `TEST_DATABASE_URL` is not set in the current shell |
| Migration target is wrong | Confirm `DATABASE_URL` in `backend/.env`; Alembic does not store a URL |

## Operational cautions

- Treat `alembic downgrade`, `DROP DATABASE`, and `DROP TABLE` as destructive. Request
  approval before running them against a database that contains real security history.
- Back up the database before applying migrations to non-development data.
- Keep connection strings and passwords out of logs, screenshots, tickets and commits.

See [`database-architecture.md`](database-architecture.md) for the full schema, constraints,
relationships and deletion rules.
