# Infrastructure Health: WebSocket, Ubuntu SSH, and UFW

This document records why the WebSocket, Ubuntu SSH, and UFW cards showed
OFFLINE/UNKNOWN, what was fixed, and how to verify each component. No status
is ever forced to ONLINE — every value below comes from a real probe.

## Root causes found

### WebSocket showed OFFLINE
1. **HTTP 431 on the handshake (primary).** The `websockets` library used by
   uvicorn caps a single header *line* at 8 KiB
   (`WEBSOCKETS_MAX_LINE_LENGTH`) and at 128 headers by default. A browser
   profile with a large accumulated `Cookie:` line (all localhost cookies are
   sent to every localhost port) exceeded 8 KiB, so every handshake retry was
   rejected with `431 Request Header Fields Too Large` — visible in the
   backend log every ~30 s (the client's retry backoff cap), while plain HTTP
   requests with the same cookies succeeded. Fix: launch uvicorn with
   `WEBSOCKETS_MAX_LINE_LENGTH=262144`, `WEBSOCKETS_MAX_NUM_HEADERS=512`, and
   `--h11-max-incomplete-event-size 262144` (see "Running the backend").
   Verified: a WebSocket handshake carrying a 100 KB Cookie header now
   connects, and the recurring 431s stopped.
2. **Frontend state-replay bug.** `useRealtimeEvents` never replayed the
   current connection state to components that mounted after the shared
   socket was already live, leaving them stuck at CONNECTING. Fixed in
   `frontend/src/lib/realtime-client.ts` (state replay on subscribe) and
   extended with RECONNECTING/ERROR states, a 20 s ping heartbeat, and
   connection statistics (reconnect count, last heartbeat, last error).

### Ubuntu SSH showed UNKNOWN
- There was no dedicated SSH probe. The System Health page derived "SSH"
  solely from the *firewall* health fetch; when that fetch failed or timed
  out (SSH auth to the lab VM can take 5–10 s under load, against a 10 s
  connect timeout), both SSH and UFW fell back to UNKNOWN together.
- The Ubuntu VM was also found in VirtualBox *saved* state (and later powered
  off after a host restart), at which point SSH genuinely timed out.
  Resume/start it with `VBoxManage startvm "Ubuntu" --type headless`.
- After the host changed subnet/DHCP lease, Ubuntu's UFW rules did not allow
  SSH from the current Windows host IP (`.12`), so port 22 timed out from the
  control plane while ICMP/HTTP still worked. Fixed with scoped rules
  (22/tcp and 443/tcp from the current host IP only), applied via the Kali
  jump host because SSH from Windows was blocked by those very rules.

### UFW showed UNKNOWN
- Same conflated fallback as SSH (one shared fetch), plus the helper did not
  expose default policies. The restricted helper
  (`ubuntu/firewall/ir-ufw-helper`, deployed to
  `/usr/local/sbin/ir-ufw-helper` with backup
  `ir-ufw-helper.bak-20261218`) now appends the `ufw status verbose`
  `Default:` line to its status output, and the backend parses
  default incoming/outgoing policies and rule count from it.
- Inactive vs unreachable are now distinct: installed-but-inactive reports
  `ONLINE` + `INACTIVE` (yellow), never OFFLINE.

## What was implemented

- **Backend:** `GET /api/system/infrastructure`
  (`app/services/infrastructure_health.py`,
  `app/schemas/infrastructure.py`). Independent real probes for FastAPI,
  PostgreSQL, WebSocket hub, Ubuntu SSH (TCP + handshake + pinned host key +
  auth + fixed `hostname` diagnostic), UFW (restricted helper status +
  policies + rule count), Suricata/Nginx (latest stored telemetry), and
  Wazuh. Fresh SSH/helper probes are cached for
  `INFRASTRUCTURE_HEALTH_CACHE_SECONDS` (default 30) so polling cannot hammer
  Ubuntu; `?refresh=true` forces a fresh probe. Latest SSH/UFW/WebSocket/
  Wazuh results are persisted to `system_status`, and a WebSocket
  `infrastructure_status` event is published **only on status changes**.
  Requires `SYSTEM_HEALTH_READ` (administrator).
- **SSH classification:** `ONLINE`, `OFFLINE`, `AUTH_FAILED`, `TIMEOUT`,
  `CONFIG_ERROR` (incl. host-key mismatch / not configured), `UNKNOWN`.
- **UFW classification:** `ONLINE` with `ACTIVE`/`INACTIVE`, `OFFLINE`
  (monitoring unavailable via SSH), `NOT_INSTALLED`, `PERMISSION_DENIED`,
  `CONFIG_ERROR`, `ERROR` — with default policies and rule count when read.
- **Frontend:** Overview Infrastructure Status now shows separate Ubuntu SSH
  and UFW cards (hostname/IP/port/latency; policies/rule count), a WebSocket
  card fed by live connection stats (state, heartbeat, reconnect count, last
  error), 30 s polling plus a manual **Refresh Status** button, and instant
  refetch on `infrastructure_status` events. The System Health page uses the
  same centralized probes for its SSH/UFW rows. Legacy per-service reads
  remain as fallback for roles without system-health permission.
- **Timeouts:** `UBUNTU_SSH_CONNECT_TIMEOUT=20`,
  `UBUNTU_SSH_COMMAND_TIMEOUT=25` in `backend/.env`; overview/system-health
  no longer launch duplicate concurrent SSH probes when the centralized
  probe succeeds.

## Running the backend (WebSocket header limits)

```powershell
$env:WEBSOCKETS_MAX_LINE_LENGTH = '262144'
$env:WEBSOCKETS_MAX_NUM_HEADERS = '512'
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --h11-max-incomplete-event-size 262144
```

These variables are read by the `websockets` library at import time; they are
process launch environment, not backend settings. Without them, browsers
sending >8 KiB Cookie lines get HTTP 431 on the WebSocket handshake.

## Ubuntu configuration changes made

- UFW: `allow from <current Windows host IP> to any port 22/443 proto tcp`
  (scoped to the control-plane host; re-add after future DHCP/subnet changes
  — check first with `sudo ufw status numbered`).
- Helper: `/usr/local/sbin/ir-ufw-helper` updated (status now appends the
  verbose `Default:` policy line); previous version backed up at
  `ir-ufw-helper.bak-20261218`.
- Kali: `/usr/local/bin/air-scan-runner` updated to the repo version
  (md5 `5f267904ad8e61e3abe0e64b5dfd9880`); previous backup
  `air-scan-runner.bak-20261218`. No SSH security settings were weakened; no
  new sudo grants were added.
- `C:\air-certs\ubuntu-known_hosts`: entries corrected/add­ed for the VMs'
  current addresses after verifying fingerprints against previously pinned
  keys (Ubuntu `a1d6a7f7…`, Kali unchanged).

## Verify each service

```powershell
# Backend + infrastructure endpoint (admin token required)
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --h11-max-incomplete-event-size 262144
curl http://127.0.0.1:8000/api/system/health

# Ubuntu (from Windows, after UFW allows this host)
ssh hennel@<ubuntu-ip> "systemctl is-active ssh wazuh-manager wazuh-indexer wazuh-dashboard suricata nginx ufw"
ssh hennel@<ubuntu-ip> "echo '{\"action\":\"status\"}' | sudo -n /usr/local/sbin/ir-ufw-helper"

# VirtualBox VM state
VBoxManage list runningvms
VBoxManage startvm "Ubuntu" --type headless   # if saved/poweroff
```

## Tests performed

- Backend: `tests/test_infrastructure_health.py` (classification, policies,
  caching, transition-only events, endpoint authz incl. persistence) — with
  `tests/test_firewall.py`: **25 passed**.
- Frontend: `lint`, `typecheck`, `build` clean.
- Live: `/api/system/infrastructure?refresh=true` returns ONLINE for every
  component with real values (SSH hostname/latency, UFW ACTIVE,
  deny-in/allow-out, rule count); browser overview/system-health cards show
  the same; a 100 KB-cookie WebSocket handshake connects; backend-restart
  reconnect transitions the UI RECONNECTING → LIVE.
