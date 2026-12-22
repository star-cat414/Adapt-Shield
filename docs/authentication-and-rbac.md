# Authentication and RBAC

Phase 3 adds a real authentication and role-based access control (RBAC) layer to the
Automated Incident Response System. It reuses the Phase 1/2 `users`, `roles`, `user_roles`
and `audit_logs` tables. No duplicate identity models were introduced.

FastAPI remains the only source of authorization truth. The Next.js console authenticates
through a small backend-for-frontend (BFF) layer and never receives a token that client-side
JavaScript can read.

## Trust boundaries

```text
Browser (Next.js client components)
  │  same-origin fetch, no token in JavaScript
  ▼
Next.js server (route handlers + server components)
  │  server-to-server REST, Bearer token attached server-side
  ▼
FastAPI control plane
  │  verifies JWT, loads user + roles from PostgreSQL on every request
  ▼
PostgreSQL
```

- The JWT signing secret (`JWT_SECRET_KEY`) exists only in the FastAPI environment.
- The browser receives an HttpOnly session cookie and a readable double-submit CSRF cookie.
- Client components never read `localStorage` or `sessionStorage` for authentication.
- Role checks in the UI are cosmetic. FastAPI re-checks every protected operation.

## Password storage

- Passwords are hashed with Argon2 through `pwdlib[argon2]`.
- Only the hash is stored in `users.hashed_password`. The column is never returned by an API
  schema, never written to audit details, and never logged.
- Password policy: at least 12 characters, including an uppercase letter, a lowercase
  letter, a digit and a special character.
- Login uses a dummy Argon2 verification for unknown usernames so response timing does not
  reveal whether an account exists.

## JWT access tokens

| Property | Value |
|---|---|
| Algorithm | `HS256` (enforced; no `none`/asymmetric confusion) |
| Subject (`sub`) | User UUID |
| Issuer | `JWT_ISSUER` (default `air-soc-control-plane`) |
| Lifetime | `ACCESS_TOKEN_EXPIRE_MINUTES` (default 15) |
| Signature secret | `JWT_SECRET_KEY`, minimum 32 characters, from `.env` |

Verification rejects malformed tokens, wrong signatures, expired tokens, wrong issuers,
missing subjects, deleted users and inactive users. Roles embedded in a token are never
trusted: `get_current_user` reloads the user and roles from PostgreSQL on every request.

Tokens are not stored in a revocation table. Instead, changing a password sets
`users.password_changed_at`; any token issued at or before that timestamp is rejected. This
invalidates older sessions without a new table.

## Roles and permissions

Permissions are defined once in `backend/app/core/permissions.py` and enforced by FastAPI
dependencies. Roles are stored in the `roles` table; the seed order is `administrator`,
`analyst`, `operator`, `viewer`.

| Permission | Administrator | Analyst | Operator | Viewer (legacy) |
|---|:---:|:---:|:---:|:---:|
| `users:read` / `users:create` / `users:update` / `users:deactivate` / `users:assign_roles` | ✅ | — | — | — |
| `alerts:read` | ✅ | ✅ | ✅ | ✅ |
| `incidents:read` | ✅ | ✅ | ✅ | ✅ |
| `incidents:create` / `incidents:update` / `incidents:assign` | ✅ | ✅ | — | — |
| `firewall:read` | ✅ | ✅ | ✅ | ✅ |
| `firewall:execute` | ✅ | — | ✅ | — |
| `response_actions:read` | ✅ | ✅ | ✅ | ✅ |
| `policies:read` / `policies:manage` | ✅ | — | — | — |
| `reports:read` | ✅ | ✅ | — | ✅ |
| `audit:read` | ✅ | — | — | — |
| `system:health` | ✅ | — | — | — |
| `system:settings` | ✅ | — | — | — |

Interpretation:

- **Administrator** manages users, roles, policies and settings.
- **Analyst** analyses alerts and incidents, views firewall status, response history and
  reports, but cannot execute blocks or manage users/policies.
- **Operator** views alerts, incidents and firewall status, executes authorised manual
  block/unblock actions and views response history, but cannot manage users, roles, policies
  or settings.
- **Viewer** is retained from Phase 2 as a read-only role.

Safety rules enforced by the user service:

- Only administrators can create users, change status or assign roles.
- Administrators cannot change their own roles (prevents self-escalation or accidental
  self-lockout).
- The last active administrator cannot be deactivated or stripped of the administrator role.
- Deactivation is preferred over deletion; accounts are disabled, not removed.
- Usernames and emails are unique, case-insensitively, via functional unique indexes.

## API endpoints

### Authentication

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | Public | Username or email + password; sets cookies; returns token and safe user |
| GET | `/api/auth/me` | Authenticated | Current user, roles and permissions |
| POST | `/api/auth/change-password` | Authenticated | Verify current password, enforce policy, invalidate older tokens |
| POST | `/api/auth/logout` | Authenticated | Clear cookies and audit logout |

Login accepts `{"identifier": "...", "password": "..."}`. Invalid credentials, unknown
accounts and inactive accounts all return the same generic `401` error.

### User administration (administrator only)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/users` | List users (`limit`, `offset`) |
| GET | `/api/users/{user_id}` | Read one user |
| POST | `/api/users` | Create a user with an initial password and optional roles |
| PUT | `/api/users/{user_id}` | Update username or email |
| PATCH | `/api/users/{user_id}/status` | Activate or deactivate a user |
| PATCH | `/api/users/{user_id}/roles` | Replace a user's roles |

All write endpoints validate input, prevent escalation, audit the action and return safe
`UserRead` objects with no password fields.

## Environment variables

Backend (`backend/.env`):

| Variable | Purpose |
|---|---|
| `JWT_SECRET_KEY` | HS256 signing secret. Required. Minimum 32 characters. Never commit it. |
| `JWT_ALGORITHM` | Must be `HS256`. |
| `JWT_ISSUER` | Token issuer claim. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access token lifetime, default `15`. |
| `AUTH_COOKIE_NAME` | HttpOnly session cookie name. |
| `CSRF_COOKIE_NAME` | Double-submit CSRF cookie name. |
| `AUTH_COOKIE_SECURE` | Set `true` behind HTTPS. Required in production. |
| `AUTH_COOKIE_SAMESITE` | `lax` (default) or `strict`. |

Generate a local secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

Paste the value into `backend/.env`. `.env.example` contains only a placeholder and the
configuration validator rejects it.

Frontend (`frontend/.env.local`):

| Variable | Purpose |
|---|---|
| `AIR_API_BASE_URL` | Server-side FastAPI base URL. Never exposed to the browser. |
| `AIR_SESSION_COOKIE_SECURE` | Set `true` when the console is served over HTTPS. |

## Initial administrator

There is no public administrator registration. Create the first account with the CLI from
`backend/`:

```powershell
.\.venv\Scripts\Activate.ps1
python -m app.cli.create_admin
```

The command prompts for username, email and a password via `getpass` (never echoed). It
seeds the default roles, refuses to run if any administrator already exists, applies the
password policy, hashes the password and writes an `user.initial_admin_created` audit entry.
Flags `--username` and `--email` are available; the password is always prompted.

Sign in afterwards and change the password. Further administrators should be created through
the authenticated user-management API.

## Frontend flow

1. The user submits `/login`.
2. The browser posts to the Next.js route handler `POST /api/session/login`.
3. The route handler calls FastAPI `POST /api/auth/login` server-to-server.
4. On success it stores the JWT in an HttpOnly, `SameSite=Lax` cookie (`Secure` in
   production) and sets a readable CSRF cookie. Only the safe user summary is returned to the
   browser.
5. Server components read the cookie with `getCurrentUser()` and forward the token to
   `/api/auth/me`.
6. `proxy.ts` performs an optimistic redirect: unauthenticated visitors are sent to `/login`.
   The authoritative check remains the dashboard layout and FastAPI.
7. Sign-out posts to `POST /api/session/logout` with the `X-CSRF-Token` header, calls the
   FastAPI logout endpoint and clears both cookies.
8. Navigation items are filtered by the permissions returned from `/api/auth/me`. Hiding an
   item is a UI convenience only.

Unsafe cookie-authenticated requests must carry a matching `X-CSRF-Token` header
(double-submit validation). Bearer-token API clients are not affected by the CSRF check.

## Audit events

The audit log records at least:

- `auth.login_succeeded`, `auth.login_failed` (invalid credentials or inactive account)
- `auth.logout`
- `auth.password_changed`, `auth.password_change_failed`
- `user.created`, `user.updated`, `user.status_changed`, `user.roles_changed`
- `user.initial_admin_created`
- Authorization failures are reported by the API error layer with request IDs.

Audit details contain identifiers and role names only. Passwords, hashes, tokens and secrets
are never written to audit records or application logs.

## Migration

Phase 3 adds one additive Alembic migration:

- `backend/alembic/versions/b7c1e4f2a9d0_phase_3_authentication.py`

It adds nullable `users.last_login_at` and `users.password_changed_at` columns plus
case-insensitive unique indexes on `lower(username)` and `lower(email)`. It does not rewrite
existing rows. The applied Phase 2 migration `d33b2a9756ae` is left untouched.

```powershell
cd backend
python -m alembic upgrade head
python -m alembic check
```

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

With a disposable PostgreSQL database:

```powershell
$env:TEST_DATABASE_URL='postgresql+psycopg://air_test:<PASSWORD>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q
```

The suite covers login success and failure, unknown/inactive accounts, valid/invalid/expired/
missing tokens, password changes, administrator/analyst/operator permissions, `401` vs `403`,
forged role claims, self-role-change prevention, last-administrator protection, duplicate
user rejection, hidden hash/secret material and audit behaviour. Integration tests roll back
per test and are skipped when `TEST_DATABASE_URL` is not set.

Frontend checks:

```powershell
cd frontend
npm run lint
npm run typecheck
npm run build
```

## Limitations

- Access tokens are short-lived and not individually revocable; changing the password
  invalidates older tokens. There are no refresh tokens in Phase 3.
- The login endpoint has no rate limiting yet. Put it behind a reverse proxy with request
  limits before exposing it beyond a trusted network.
- The console uses a `SameSite=Lax` cookie by design; a cross-site deployment would need
  additional review.
- Wazuh integration, alert ingestion, automated response, the policy engine and Ubuntu
  firewall execution remain later phases. RBAC now defines and enforces the permissions those
  phases will consume.
