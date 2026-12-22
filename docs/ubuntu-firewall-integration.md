# Ubuntu SSH firewall integration (Phase 8)

Secure, manual-first UFW control from the Windows FastAPI backend to the
Ubuntu Server over SSH — using **only** the pre-existing restricted helper.
No arbitrary shell, no passwords, no automatic incident-triggered actions
(Phase 9), and no Ubuntu configuration is modified by the application.

```text
Next.js (browser)
  → BFF route (CSRF + HttpOnly session cookie)
    → FastAPI (/api/firewall/*, RBAC + audit)
      → Paramiko SSH (key auth, verified host key, ir-firewall user)
        → sudo -n /usr/local/sbin/ir-ufw-helper   (JSON on stdin)
          → ufw (fixed argv, project comment marker)
```

## Verified helper interface (inspected on the host)

The helper was configured manually before this application and verified
read-only during Phase 8 development:

- **Path:** `/usr/local/sbin/ir-ufw-helper` (Python 3 script).
- **Sudoers:** `ir-firewall ALL=(root) NOPASSWD: /usr/local/sbin/ir-ufw-helper`
  — the dedicated `ir-firewall` user may run only this exact binary as root.
- **Invocation:** `sudo -n /usr/local/sbin/ir-ufw-helper` with one JSON object
  on stdin (max 4096 bytes); unexpected keys are rejected.
  - `{"action": "status"}`
  - `{"action": "block", "ip": "<ipv4-or-ipv6>"}`
  - `{"action": "unblock", "ip": "<ipv4-or-ipv6>"}`
- **Output:** one JSON object on stdout:
  `{success, action, ip, message, error, dry_run}`. For `status`, `message`
  contains the `ufw status numbered` text.
- **Exit codes:** `0` ok, `1` validation, `2` configuration, `3` ufw error,
  `99` internal.
- **Config:** `/etc/ir-ufw-helper/config.json` with `protected_ips`,
  `allowlisted_ips` (exact IPs, no CIDRs) and `dry_run` (default `true`).
  Empty/invalid protected lists fail closed (exit 2).
- **Rules:** block inserts a DENY rule at position 1 with comment `ir-ufw-helper`
  (`ufw --force insert 1 deny from <ip> to any comment ir-ufw-helper`);
  block/unblock are idempotent for project-managed rules; unblock deletes by
  the verified rule number only. The helper additionally requires the target
  IP to be present in its `allowlisted_ips` — **add an IP there (Ubuntu-side,
  manual step) before expecting a real block of that target to succeed.**
  The helper rejects unspecified/multicast/loopback/link-local IPs itself.

The backend never invents operations the helper does not support: there is
no direct `ufw` invocation from user input and no shell string anywhere —
the fixed command constant plus JSON stdin is the entire remote surface.

## SSH authentication setup (key only, host-verified)

1. Generate a dedicated keypair on the Windows host (never commit it):
   ```powershell
   ssh-keygen -t ed25519 -a 64 -f C:\path\to\ir-firewall-ed25519 -C "air-firewall-backend"
   ```
2. **Manual Ubuntu step (explicit approval required):** append the *public*
   key to `/home/ir-firewall/.ssh/authorized_keys` (mode `0600`, directory
   `0700`, owned by `ir-firewall`). Never overwrite existing keys.
3. Capture the host key into the configured known_hosts file and verify its
   fingerprint out-of-band on the VM console
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`):
   ```powershell
   ssh-keyscan -t ed25519 <ubuntu-host> >> C:\path\to\known_hosts
   ssh-keygen -lf C:\path\to\known_hosts
   ```
   The backend uses a reject policy: unknown/mismatched host keys fail closed.

## Environment configuration

```dotenv
UBUNTU_SSH_HOST=
UBUNTU_SSH_PORT=22
UBUNTU_SSH_USERNAME=ir-firewall
UBUNTU_SSH_PRIVATE_KEY_PATH=
UBUNTU_SSH_KNOWN_HOSTS_FILE=
UBUNTU_SSH_CONNECT_TIMEOUT=10
UBUNTU_SSH_COMMAND_TIMEOUT=15
UBUNTU_FIREWALL_ENABLED=false
UBUNTU_FIREWALL_DRY_RUN=true
PROTECTED_IPS=
PROTECTED_CIDRS=
```

Invalid key/known-hosts paths fail configuration validation at startup.
`PROTECTED_*` reuses the Phase 7 settings (no duplicated system) and invalid
values fail fast. Add your Windows SOC and Ubuntu management addresses to
`PROTECTED_IPS` (and any trusted ranges to `PROTECTED_CIDRS`).

## Operations & safety

| Operation | Helper action | Notes |
|---|---|---|
| Health / test connection | `status` | Connectivity + helper reachability |
| UFW status / rules | `status` | Numbered rules parsed by the backend |
| Block IP | `block` | Validated → protected check → helper → **verify in status** |
| Unblock IP | `unblock` | Same verification discipline |

Safety rules, in order: integration enabled + configured → strict
`ipaddress` validation → protected-IP refusal (built-in loopback/
unspecified/multicast/broadcast/link-local + configured IPs/CIDRs) →
duplicate/idempotency handling → **dry-run short-circuit** → helper
execution → post-operation verification against live UFW status. Success is
only reported after verification; failures record a failed `ResponseAction`
and audit event and surface a safe categorized error. Blocked IPs are tracked
in the existing `blocked_ips` table (one active row per IP); unblocking
marks the row `unblocked` (history preserved).

**Dual dry-run:** the backend `UBUNTU_FIREWALL_DRY_RUN=true` (default)
simulates without calling the helper at all. Even with backend dry-run off,
the helper's own `dry_run` config (currently `true` on the VM) prevents
changes and the backend treats that response as verification failure rather
than success. A real change therefore requires both flags deliberately set —
backend env (manual) and Ubuntu helper config (manual, approval-gated).

## RBAC

| Role | Read (health/status/rules/blocked/actions) | Execute (test/block/unblock) |
|---|---|---|
| Administrator | ✅ | ✅ |
| Analyst | ✅ | ❌ |
| Operator | ✅ | ✅ |
| Viewer | ✅ | ❌ |
| Unauthenticated | ❌ 401 | ❌ 401 |

Enforced by FastAPI (`firewall:read` / `firewall:execute`); frontend checks
are cosmetic only.

## API endpoints

| Endpoint | Permission | Description |
|---|---|---|
| `GET /api/firewall/health` | read | SSH/helper/UFW reachability summary incl. dry-run + error category |
| `GET /api/firewall/status` | read | UFW active flag + parsed numbered rules |
| `GET /api/firewall/rules` | read | Rules only |
| `GET /api/firewall/blocked-ips` | read | `blocked_ips` records (`status`, `ip` filters, pagination) |
| `POST /api/firewall/test-connection` | execute | Runs helper `status`; audit-logged |
| `POST /api/firewall/block` | execute | `{ip, reason (≥10 chars), incident_id?}` → verified block or dry-run simulation |
| `POST /api/firewall/unblock` | execute | `{ip, reason}` → verified unblock (idempotent) |
| `GET /api/firewall/actions` | read | `response_actions` block/unblock history |
| `GET /api/firewall/actions/{id}` | read | One action record |

## Frontend

`/firewall` shows SSH/UFW/dry-run status cards, connection detail with a
test-connection button, manual block form (Operator/Admin, dry-run labelled),
blocked-IP table with unblock actions, live UFW rules, and recent actions.
Mutations go through CSRF-protected BFF routes. No SSH configuration,
key paths or environment values are ever exposed to the browser.

## Auditing

Every attempt and outcome is recorded: `firewall.block_*` /
`firewall.unblock_*` audit events (denied, dry-run, succeeded, failed,
duplicate) plus `ResponseAction` rows with actor, target, mode, timestamps,
result and safe error summaries. Private keys, passwords and tokens are
never logged.

## Troubleshooting

| Symptom | Likely cause / check |
|---|---|
| `not_configured` | SSH env incomplete (host/key/known_hosts) |
| `disabled` | `UBUNTU_FIREWALL_ENABLED=false` |
| `host_key_mismatch` | known_hosts outdated/wrong host — re-verify fingerprint on the VM console |
| `authentication_failed` | Public key not in `ir-firewall` authorized_keys, wrong key path, or permissions |
| `timeout` | Host/port unreachable or command exceeded timeouts |
| `not_allowlisted` (helper error) | Target IP absent from `/etc/ir-ufw-helper/config.json` `allowlisted_ips` (manual Ubuntu step) |
| Verification failed after block | Helper dry-run still on, `ufw` error, or rule not project-commented |
| Protected refusal | Target in built-in/configured protection — by design |

## Manual Ubuntu verification steps

1. Confirm helper + config:
   `sudo ls -l /usr/local/sbin/ir-ufw-helper /etc/ir-ufw-helper/config.json`
   and `sudo -l -U ir-firewall` (only the helper, NOPASSWD).
2. As `ir-firewall`: `echo '{"action":"status"}' | sudo -n /usr/local/sbin/ir-ufw-helper`
   (read-only; must return success JSON).
3. Confirm helper `dry_run` in config before any live test; flip it only
   with explicit approval, and add target IPs to `allowlisted_ips` likewise.
4. After any approved live block, confirm on the VM:
   `sudo ufw status numbered` shows the `ir-ufw-helper` DENY rule, and
   `/var/log/ir-ufw-helper.log` records the action.

## Security limitations

- `ir-firewall` currently has a `/bin/bash` login shell; sudoers still
  restricts privilege escalation to the helper only, but hardening the
  account shell (e.g. forcing the helper via `authorized_keys` command=)
  is a recommended future Ubuntu-side change (approval-gated, not done here).
- The helper's allowlist is exact-IP only; CIDR-wide lab ranges must be
  enumerated explicitly on the Ubuntu side.
- Backend verification trusts the helper's `status` output parsing
  (project comment marker); rules created outside the project are never
  touched.
- There are no automatic incident-triggered firewall actions in Phase 8;
  policy recommendations remain dry-run until Phase 9.

## Testing

```powershell
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<pw>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest tests/test_firewall.py -q
```

Fake SSH/helper stacks cover connection/auth/host-key/timeout categories,
fixed-command/no-shell guarantees, dry-run, protected/invalid targets,
duplicate/idempotent handling, verification failure, disabled mode, RBAC and
audit recording. No live server or real firewall change is required.
