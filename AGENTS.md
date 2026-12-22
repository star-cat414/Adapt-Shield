# AGENTS.md

Instructions for AI coding agents working in this repository.

## Project

**Automated Incident Response System for Network and Web Security Monitoring** — a Final
Year Project (FYP) SOC management platform.

The Windows host runs the control plane. An Ubuntu Server VM hosts the monitored security
infrastructure. Attack simulation runs from a separate Kali Linux VM.

## Architecture boundaries

- `backend/` — Python 3.14+, FastAPI, SQLAlchemy 2.x, PostgreSQL.
- `frontend/` — Next.js App Router, TypeScript, Tailwind CSS.
- `ubuntu/` — documentation and, later, approved restricted firewall helper assets.
- `docs/` — architecture, setup, security and phase documentation.

The Next.js application **must only** call the FastAPI REST API. It must never connect
directly to PostgreSQL, Wazuh, or the Ubuntu VM.

FastAPI is the only component allowed to communicate with:

1. Wazuh Server API (`55000`)
2. Wazuh Indexer API (`9200`)
3. The Ubuntu restricted firewall SSH helper
4. PostgreSQL

Wazuh, SSH, database and other infrastructure credentials must stay in the backend. Never
put credentials in source code, frontend environment variables, logs, API responses, or
commit history.

## Phase status

Phase 1 is the foundation only. Do **not** implement the following without an explicit task:

- Wazuh API or Indexer integrations
- Authentication and authorization
- SSH or firewall command execution
- Automated response actions
- Alert ingestion, incident lifecycle, policy execution, or report generation

These are deliberate later phases. Keep placeholder UI honest: do not claim live telemetry
or enabled security actions when they are not implemented.

## Commands

Backend (PowerShell, from `backend/`):

```powershell
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
python -m pytest
```

Frontend (PowerShell, from `frontend/`):

```powershell
npm run dev
npm run lint
npm run build
```

Never run commands that modify production infrastructure as part of a normal coding task.
Never commit `.env` files. Update `.env.example` when adding configuration, using obvious
placeholders and no real secrets.

## Engineering conventions

- Backend: keep route handlers thin; put reusable logic in `app/services/`, external clients
  in `app/integrations/`, and request/response contracts in `app/schemas/`.
- Use Pydantic settings for configuration. Do not read environment variables through
  scattered `os.getenv()` calls.
- Use SQLAlchemy 2.x typed ORM patterns and migrations (Alembic) when models are introduced.
- Frontend: use the App Router, TypeScript, small reusable components, and the `@/` alias.
- Keep dependencies lightweight. Do not add Docker, a state library, or a UI framework
  without a clear project need.
- Preserve the professional dark SOC dashboard visual language.
- Add or update tests whenever behavior changes. Do not claim a check passed unless it was
  actually executed and observed.
- Inspect files before overwriting or deleting them. Do not remove user data.

## Security rules

- Validate and constrain all external input.
- Default to least privilege and fail closed for firewall/response features.
- Never expose stack traces, SQL, credentials or internal connection strings to clients.
- Log security-relevant events without logging secrets or authentication tokens.
- CORS is allow-listed. Do not use wildcard origins in production.
- Treat any future firewall helper as an allow-listed command interface, never as arbitrary
  shell access.
