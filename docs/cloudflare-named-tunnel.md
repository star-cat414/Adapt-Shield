# Persistent backend URL via Cloudflare Named Tunnel

Goal: **one fixed public HTTPS URL** for the FastAPI backend (e.g.
`https://api.<your-domain>`) so the Vercel frontend never needs its
`NEXT_PUBLIC_API_URL` changed again. This replaces the temporary
`*.trycloudflare.com` quick tunnels, whose URLs expire after a few hours
and change on every restart.

```text
Browser (anywhere)
  → Vercel (Next.js, https://air-system-frontend.vercel.app)
  → Vercel server functions / BFF routes (server-to-server)
  → https://api.<your-domain>          ← NEXT_PUBLIC_API_URL (fixed forever)
  → Cloudflare edge
  → cloudflared service (this Windows PC)
  → http://127.0.0.1:8000              ← FastAPI (unchanged, loopback only)
```

The backend stays bound to `127.0.0.1` on this PC. Only the tunnel
service bridges it to the internet. All APIs remain JWT-protected exactly
as before; only `/api/system/health` is public (minimal metadata).

---

## Prerequisites

1. A **free Cloudflare account**.
2. A **domain whose DNS is managed by Cloudflare** (add the domain to
   Cloudflare first: Cloudflare dashboard → *Add a domain* → follow the
   nameserver change at your registrar). A subdomain such as
   `api.<your-domain>` will be used below; replace `<your-domain>`
   everywhere with yours.
3. The backend running locally: `http://127.0.0.1:8000/api/system/health`
   must return `{"status":"ok",…}` on this PC.
4. `cloudflared.exe` (already used for quick tunnels; download the latest
   Windows amd64 build from
   <https://github.com/cloudflare/cloudflared/releases> if missing).

In the commands below, run from the folder containing `cloudflared.exe`,
or add it to `PATH`.

## Step 1 — Authorize this machine (one-time, browser)

```powershell
cloudflared tunnel login
```

A browser opens: log in to Cloudflare and **authorize for your domain**.
This stores a certificate in `%USERPROFILE%\.cloudflared\cert.pem`.

## Step 2 — Create the named tunnel

```powershell
cloudflared tunnel create air-soc-api
```

Creates `%USERPROFILE%\.cloudflared\<tunnel-id>.json` (credentials file —
treat like any other credential: never commit it) and prints the tunnel ID.

## Step 3 — Route DNS to the tunnel

```powershell
cloudflared tunnel route dns air-soc-api api.<your-domain>
```

Creates a proxied `api.<your-domain>` CNAME pointing at the tunnel. This
hostname is now permanent.

## Step 4 — Tunnel configuration (ingress to the local backend)

Create `%USERPROFILE%\.cloudflared\config.yml`:

```yaml
tunnel: <tunnel-id-from-step-2>
credentials-file: C:\Users\<windows-user>\.cloudflared\<tunnel-id>.json

ingress:
  - hostname: api.<your-domain>
    service: http://127.0.0.1:8000
  - service: http_status:404
```

Rules are evaluated top-down; the catch-all `404` ensures unknown
hostnames on this tunnel never reach the backend.

## Step 5 — Test in the foreground

```powershell
cloudflared tunnel --config %USERPROFILE%\.cloudflared\config.yml run air-soc-api
```

In another terminal verify:

```powershell
curl.exe https://api.<your-domain>/api/system/health
# → {"status":"ok", … "database":{"status":"ok"}…}
```

Stop with `Ctrl+C` once verified.

## Step 6 — Run as a Windows service (survives logoff/reboot)

From an **elevated** PowerShell (Run as administrator):

```powershell
cloudflared service install
sc.exe query cloudflared
```

Verify the service is reading the config above (it uses
`%USERPROFILE%\.cloudflared\config.yml` of the installing user), then:
`https://api.<your-domain>/api/system/health` must return `200` again,
and keep returning `200` after a PC reboot with nobody logged in at a
desktop session. Manage it with:

```powershell
Restart-Service cloudflared   # after editing config.yml
Stop-Service cloudflared      # temporary shutdown
cloudflared service uninstall # full removal (run elevated)
```

## Step 7 — Point the frontend at the fixed URL (Vercel)

Vercel → Project → **Settings → Environment Variables** (Production):

| Variable | Value |
|---|---|
| `NEXT_PUBLIC_API_URL` | `https://api.<your-domain>` |
| `AIR_SESSION_COOKIE_SECURE` | `true` |

That is the only URL that ever needs to be set. The frontend resolves it
in one place (`frontend/src/lib/api.ts` → `getApiBaseUrl()` /
`buildApiUrl()`, precedence `NEXT_PUBLIC_API_URL` → legacy
`AIR_API_BASE_URL` alias → `http://127.0.0.1:8000` local default).
`frontend/.env.vercel` in the repo is a gitignored reference copy of
these values — Vercel itself reads the dashboard values, so **redeploy**
after changing them (Deployments → ⋯ → Redeploy).

## Step 8 — Backend CORS for the Vercel origin

The browser only talks to Next.js BFF routes (server-to-server), so
login works without CORS. For completeness, the backend allowlist
(`CORS_ORIGINS` in `backend/.env`) already includes the production
origin — keep it exact, no wildcards:

```ini
CORS_ORIGINS=["http://localhost:3000","http://127.0.0.1:3000","https://air-system-frontend.vercel.app"]
```

Restart the backend after editing `.env`. Verify the preflight:

```powershell
curl.exe -i -X OPTIONS https://api.<your-domain>/api/system/health `
  -H "Origin: https://air-system-frontend.vercel.app" `
  -H "Access-Control-Request-Method: GET"
# → access-control-allow-origin: https://air-system-frontend.vercel.app
```

## Security notes

- **Do not** put a Cloudflare Access policy (email OTP / login wall) on
  `api.<your-domain>`: Vercel’s server functions call it server-to-server
  with your JWT, not through a browser session, and an Access challenge
  would break every API call. The backend’s own JWT auth is the security
  boundary; the tunnel only provides reachability.
- Keep FastAPI on `127.0.0.1:8000` (never `0.0.0.0`) — the tunnel is the
  only inbound path.
- `cert.pem` and `<tunnel-id>.json` in `%USERPROFILE%\.cloudflared\` are
  credentials: never commit, back up privately only.
- Rotate/revoke if leaked: `cloudflared tunnel revoke <tunnel-id>` then
  repeat steps 2–5 (hostname/DNS can stay the same).
- Quick tunnels (`cloudflared tunnel --url …`) remain useful for ad-hoc
  tests but must never be the configured production URL.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Cloudflare `1033` page | Tunnel service down / not registered | `sc.exe query cloudflared`, check Event Viewer logs, restart service |
| `530` from edge | Tunnel up, backend down | Start FastAPI; check `http://127.0.0.1:8000/api/system/health` locally |
| Vercel still shows old error | Stale env on old deployment | Confirm value in dashboard = `https://api.<your-domain>`, then **Redeploy** |
| Login works, data pages error | Preview deployment using Production-scoped vars (or vice versa) | Set the variable for the environment you are visiting, redeploy |
| Preflight CORS failure | Origin mismatch (scheme/trailing slash) | Origin must be exactly `https://air-system-frontend.vercel.app` in `CORS_ORIGINS`; restart backend |
| `429` provisioning | Quick-tunnel rate limit (not named tunnels) | Wait a few minutes, or just use the named tunnel |
