# AIR/SOC Frontend

Next.js 16 App Router frontend for the Automated Incident Response System.

## Commands

```powershell
npm run dev
npm run lint
npm run typecheck
npm run build
npm start
```

Copy `.env.example` to `.env.local` and set the server-side FastAPI URL:

```dotenv
AIR_API_BASE_URL=http://127.0.0.1:8000
```

The frontend fetches `GET /api/system/health` on the server. No Wazuh, SSH or PostgreSQL
credentials are available to the browser. In Phase 1 the login form is intentionally disabled
and only the dashboard preview is available.

See the repository [`README.md`](../README.md) and [`AGENTS.md`](../AGENTS.md) for the full
project rules.
