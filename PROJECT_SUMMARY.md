# AIR System — Project Summary

Automated Incident Response (AIR) SOC dashboard: real-time network & web
security monitoring with automated, administrator-approved response.

## Architecture

```
Kali (attack simulation, authorized lab only)
   |  HTTP/SSH probes
   v
Ubuntu security server (192.168.1.8)
   |-- Nginx (School Management System portal)
   |-- Suricata IDS (eve.json -> Wazuh agent)
   |-- Wazuh Manager :55000 / Indexer :9200 (internal only)
   |-- UFW firewall (restricted helpers only)
   v  SSH tunnel (55000/9200 -> Windows loopback)
Windows control plane
   |-- FastAPI backend :8000 (only component with infra credentials)
   |-- Next.js frontend :3000 (browser talks ONLY to Next.js/BFF)
   |-- PostgreSQL
   |-- WebSocket hub (/ws/security-events) publishing ingested alerts
   |-- Scan runner executor -> Kali forced-command runner (ping/nmap/nikto/hydra)
```

Canonical event store: `alerts` (one row per Wazuh document, unique
`wazuh_alert_id`; ingestion normalizes Suricata/Nginx/Wazuh decoders).
Correlation groups alert bursts into incidents deterministically.

## Navigation (9 items)

Overview · Network Monitoring · Web Monitoring · Security Testing ·
Security Alerts · Incidents · Security Tools · Reports · Settings

Specialist pages remain at their URLs and are linked from Security Tools:
firewall, response center/history, policies, whitelist, threat intel,
IP investigation, AI Attack Intelligence, Detection Rules, Telegram,
system health, audit logs, Wazuh sync panel.

## Features

- **Overview** — essential cards (network/web events, blocking, live traffic,
  tool statuses), severity/trend/reponse charts, 7-day default range.
- **Network Monitoring** — live interface counters + rates (real deltas),
  socket snapshots, hosts/topology, service ports, top talkers (event-based),
  protocol distribution, attack groups, paginated Suricata events, CSV export.
- **Web Monitoring** — Nginx-sourced attacks on the School Management System.
- **Security Testing Center** — queued ping/nmap/nikto/hydra jobs executed on
  Kali via a forced-command runner; lab allowlist enforced in API + runner;
  hydra limited to the `admin` test account with ≤10 predefined passwords
  that are never stored; full history in PostgreSQL.
- **AI Attack Intelligence** — deterministic pattern discovery over stored
  alerts; Suricata/Wazuh rule recommendations with syntax/safety/functional
  validation; admin approval required; installation via restricted helper
  with backup + engine verification + rollback. Optional LLM prose
  enrichment (`AI_*` env) — rule content always comes from templates.
- **Incidents** — deterministic correlation from alert bursts.
- **Response** — dry-run mode by default; real UFW block/unblock only through
  the restricted helper behind policy + approval gates. Protected IPs can
  never be blocked.
- **Telegram** — critical/high notifications with dedupe (backend-only).

## Target web application

**Greenwood School Management System** on Ubuntu Nginx (`/var/www/html`):
Home, Students, Teachers, Classes, Courses, Attendance, Examinations,
Results, Login (`admin` / `AirLab@2026`, 401 on failure), Documents upload
(FIM-tested; PHP execution denied in `/uploads`). Source in
`ubuntu/school-portal/`. Lab-only — never internet-exposed.

## APIs (added/changed)

- `GET /api/network/live|talkers|protocols|timeseries`
- `POST /api/security-tools/{ping,nmap,nikto,hydra}`, `GET /api/security-tools[/{id}]`, `POST /api/security-tools/{id}/stop`
- `WS /ws/security-events`, `/ws/network-monitoring`, `/ws/web-monitoring` (cookie-auth, heartbeat, channels)
- `POST /api/ai/discover`, `GET /api/ai/overview|patterns|recommendations[/{id}]`, `POST …/validate|approve|reject|install`
- `GET /api/rules`, `POST /api/rules/sync-from-host`, `POST /api/rules/{id}/enable|disable|rollback`
- Existing: `/api/dashboard`, `/api/alerts` (+search/rule_ids/status), `/api/incidents`, `/api/policies`, `/api/firewall`, `/api/response`, `/api/investigation/ip`, `/api/threat-intel`, `/api/whitelist`, `/api/reports`, `/api/notifications`, `/api/wazuh/*`, `/api/system/*`

## Database changes

- Phase 17 (`b7a1c9d4e2f0`): attack_patterns, ai_rule_recommendations,
  detection_rules, rule_validation_results, rule_installation_history.
- Phase 19 (`c3f9a8e1b742`): scan_jobs, scan_results.
- No other schema changes; existing data preserved.

## Starting services

Windows (PowerShell):

```powershell
cd automated-incident-response\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd ..\frontend
npm run start   # after npm run build on code changes
```

SSH tunnel to Ubuntu (Wazuh 55000/9200): see `docs/` runbook; script kept
outside Temp for persistence. Kali VM must be running for scan jobs and
attack tests; its IP resolves via `KALI_HOST` or `KALI_MAC` ARP lookup.

## Testing

- Backend: `.\.venv\Scripts\python.exe -m pytest -q` (set
  `TEST_DATABASE_URL` to a `*_test` database for DB suites).
- Frontend: `npm run lint && npm run typecheck && npm run build`.
- Live checks used during development: Kali ping/nmap/nikto/hydra against
  the school portal (results in Security Testing history); websocket
  connect/ping/event flow; Wazuh-based XSS detection after ingestion.

## Known limitations

- Top talkers are event-based (no per-IP byte accounting in telemetry).
- Protocol packets/bytes are not stored (event counts only); call N/A.
- Hydra passwords are memory-only by design (lost on backend restart).
- Nginx has no native detection rules — Wazuh decoders + Suricata HTTP
  rules do web detection; ModSecurity/CRS not installed in this lab.
- DHCP renumbers lab hosts; prefer reservations. Kali IP is auto-resolved
  from `KALI_MAC`; Ubuntu IP is `UBUNTU_SSH_HOST` in `backend/.env`.
- LLM enrichment untested against a live provider (none configured).

## Security posture

Credentials only in gitignored `backend/.env`; host keys pinned
(`C:\air-certs\ubuntu-known_hosts`); restricted sudoers for helpers only;
no arbitrary shell anywhere (argv arrays + JSON stdin); admin-only
mutations; audit log for every administrative action; response mode
starts in dry-run and AUTO_BLOCK stays off unless explicitly enabled.
