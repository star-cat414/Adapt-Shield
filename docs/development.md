# Local Development

## Prerequisites

| Tool | Verified version |
|---|---|
| Windows | 11 |
| Python | 3.14.5 |
| Node.js | 22.22.2 |
| npm | 10.9.7 |
| Git | 2.53.0 |
| PostgreSQL | 18.3 |
| VS Code | 1.115.0 |

No Docker is required.

## Backend

```powershell
cd backend
python -m venv .venv                # already created in this workspace
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env         # set DATABASE_URL first
.\.venv\Scripts\python.exe -m alembic upgrade head
python -m app.db.init_db             # optional reference roles
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- API: <http://127.0.0.1:8000>
- Health: <http://127.0.0.1:8000/api/system/health>
- Database health: <http://127.0.0.1:8000/api/system/database-health>
- Swagger: <http://127.0.0.1:8000/docs>
- ReDoc: <http://127.0.0.1:8000/redoc>

Run unit tests (PostgreSQL integration tests are skipped without `TEST_DATABASE_URL`):

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Run the full suite against a disposable `_test` database:

```powershell
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<APP_PASSWORD>@localhost:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q
```

Schema changes:

```powershell
.\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Review every generated migration before applying it. Do not use `Base.metadata.create_all()`
as the migration strategy.

## Frontend

```powershell
cd frontend
npm install
Copy-Item .env.example .env.local
npm run dev
```

Open <http://localhost:3000>. The root redirects to `/login`; use **Continue to dashboard
preview** to enter the SOC shell.

The frontend calls FastAPI server-side using `AIR_API_BASE_URL`. If FastAPI is not running,
the overview health panel shows an honest “unreachable” state instead of failing the page.

Quality checks:

```powershell
npm run lint
npm run typecheck
npm run build
```

## Development notes

- Keep backend and frontend terminals separate.
- Never use the PostgreSQL superuser in `DATABASE_URL`.
- Apply migrations with Alembic; never rely on `create_all()` outside tests.
- Integration tests must target a disposable database whose name ends in `_test`.
- `.env` and `.env.local` are ignored. Update only `.env.example` when configuration changes.
- Authentication is not implemented. Do not expose the development server to untrusted networks.
- Do not enable firewall or response actions until the dedicated safety phases exist.
