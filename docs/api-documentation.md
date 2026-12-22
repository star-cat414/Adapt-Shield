# API documentation

Base URL: `http://127.0.0.1:8000/api` (development). All endpoints except
health/login require a Bearer JWT (browser flow: HttpOnly cookie via the
Next.js BFF). Errors use one envelope:
`{ "error": { "code", "message", "details", "request_id" } }` — never stack
traces, SQL, credentials or connection strings.

Interactive OpenAPI: `GET /openapi.json`, Swagger UI at `/docs`.

## System
| Endpoint | Auth | Description |
|---|---|---|
| `GET /system/health` | public | API + database component health |
| `GET /system/database-health` | public | `connected` + database name only |
| `GET /dashboard/overview?range_hours=24\|168\|720` | `alerts:read` | Aggregated SOC statistics: alert totals/trend, severity distribution, time series, attack categories, incident status counts, blocked IPs, response activity (Phase 10) |
| `GET /audit-logs` | `audit:read` | Audit history: `search`, `action`, `resource_type`, `user_id`, time range, pagination (Phase 10) |

## Authentication & users
| Endpoint | Auth | Description |
|---|---|---|
| `POST /auth/login` | public | Login → JWT + user/permissions |
| `GET /auth/me` | user | Current user, roles, permissions |
| `POST /auth/change-password` | user | Change own password |
| `GET /users` | `users:read` | Admin user list |
| `POST /users` | `users:create` | Create user |
| `PUT /users/{id}` | `users:update` | Update user |
| `PATCH /users/{id}/status` | `users:deactivate` | Activate/deactivate |
| `PATCH /users/{id}/roles` | `users:assign_roles` | Replace roles |

## Wazuh integration (Phase 4)
`GET /integrations/wazuh/health|manager`, `GET /agents[/{id}]`,
`GET /alerts[/{id}]` (live Indexer search, `wazuh:read`),
`POST /integrations/wazuh/sync` (`wazuh:sync`) — see `docs/wazuh-integration.md`.

## Stored alerts & ingestion (Phase 5)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /alerts` | `alerts:read` | Stored alerts: filters incl. `category`, pagination, `severity_counts` |
| `GET /alerts/{id}` | `alerts:read` | Stored alert by UUID/Wazuh ID incl. `raw_alert` |
| `POST /alerts/ingest` | `wazuh:sync` | Manual ingestion from Indexer |
| `GET /alerts/ingestion/status` | `alerts:read` | Latest persisted ingestion run |

## Incidents (Phase 6)
`GET /incidents` (search/severity/status/type/IP/assignee/time/pagination),
`GET /incidents/statistics`, `GET /incidents/assignable-users` (`incidents:assign`),
`GET /incidents/{id}` (alerts+notes+timeline), `POST /incidents` (`incidents:create`),
`PUT /incidents/{id}` (`incidents:update`), `PATCH /{id}/status` (lifecycle + summary rule),
`PATCH /{id}/assign` (`incidents:assign`), `POST/DELETE /{id}/alerts[/{alert_id}]`,
`GET/POST /{id}/notes` (append-only; Operator may append), `GET /{id}/timeline`.
See `docs/incident-management.md`.

## Policies (Phase 7)
Reads/evaluations `policies:read`; mutations `policies:manage` (Admin):
`GET/POST /policies`, `GET/PUT/DELETE /policies/{id}` (soft delete),
`PATCH /policies/{id}/status`, `GET /policies/{id}/history`,
`POST /policies/evaluate`, `GET /policies/evaluations[/{id}]`,
`PATCH /policies/decisions/{id}/approve|reject` — see `docs/policy-engine.md`.

## Firewall (Phase 8)
Reads `firewall:read`; execute `firewall:execute`:
`GET /firewall/health|status|rules|blocked-ips|actions[/{id}]`,
`POST /firewall/test-connection|block|unblock` — see
`docs/ubuntu-firewall-integration.md`. Dry-run by default; success only after verification.

## Automated response (Phase 9)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /response/status` | `firewall:read` | Mode, gates, pending/active/expiring counts, firewall reachability |
| `GET /response/config` | `firewall:read` | Effective mode + execution gate state |
| `PATCH /response/config` | `policies:manage` | Set mode (`dry_run`/`approval_required`/`auto_block`) |
| `POST /response/enable-auto-block` | `policies:manage` | Explicitly enable AUTO_BLOCK |
| `POST /response/disable-auto-block` | `policies:manage` | Immediately return to DRY_RUN |
| `GET /response/actions[/{id}]` | `firewall:read` | All response actions (decisions + executions) |
| `POST /response/actions/{id}/approve` | `firewall:execute` | Approve pending decision; executes only if all gates allow |
| `POST /response/actions/{id}/reject` | `firewall:execute` | Reject pending decision |
| `GET /response/expiring-blocks` | `firewall:read` | Blocks expiring within `within_seconds` |
| `POST /response/actions/{id}/retry-unblock` | `firewall:execute` | Manual retry of an expired block's unblock |

See `docs/automated-response-workflow.md`.

## Investigation & threat intelligence (Phase 11)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /investigation/ip?address=` | `incidents:read` | Locally observed telemetry for an IP: classification, counts, categories, recent alerts/incidents/responses, firewall block status |
| `GET /threat-intel/indicators` | `incidents:read` | List indicators (`kind`, `category`, `confidence`, `search`) |
| `POST /threat-intel/indicators` | `incidents:update` | Create manual indicator (validated per kind; duplicate → 409) |
| `PUT /threat-intel/indicators/{id}` | `incidents:update` | Update category/confidence/source/comment |
| `DELETE /threat-intel/indicators/{id}` | `incidents:update` | Delete indicator (audit preserved) |
| `POST /threat-intel/sync-from-alerts` | `incidents:update` | Derive/update IP indicators from stored alerts (30d, ≥3 events) |
| `POST/GET /incidents/{id}/evidence` | update/read | Add/list validated evidence references |
| `DELETE /incidents/{id}/evidence/{evidence_id}` | `incidents:update` | Remove evidence reference (timeline-audited) |
| `PUT /incidents/{id}/notes/{note_id}` | `incidents:update` | Edit own note (or admin); audited |

Incident lifecycle additionally allows `contained` and explanation-required
`false_positive` (admin-only reopen), severity `informational`, list filter
`destination_ip`, and responses include `progress_pct`.

## Reports & analytics (Phase 12)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /reports/overview` | `reports:read` | Aggregates for 24h/7d/30d/90d presets or validated custom UTC range (≤90d), optional `severity`/`category`: KPIs, alert & incident time series, severity distribution, categories, response activity, firewall activity |
| `POST /reports/export/csv` | `reports:read` (+`audit:read` for `audit`) | Backend CSV for `overview|alerts|incidents|responses|firewall|threat-intel|audit`; UTF-8, formula-injection escaped, 1,000-row cap (`X-Export-Truncated`); audit-logged |
| `POST /reports/export/pdf` | `reports:read` (+`audit:read` for `audit`) | Backend ReportLab PDF (A4): title/period, executive summary, KPI table, findings, detailed tables, limitations, page numbers; audit-logged |
| `GET /reports/history` | `reports:read` | Generated-report history reconstructed from `report.generated` audit events (on-demand generation; no stored files) |

No migration: Phase 12 is read-only aggregation over existing tables.

## Notifications (Phase 13)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /notifications` | authenticated (own) | Own notifications; `category` (`alert|incident|response|system`), `read_status` (`all|read|unread`), `severity`, pagination; newest first |
| `GET /notifications/unread-count` | authenticated (own) | `{unread_count}` |
| `PATCH /notifications/{id}/read` | own only | Mark read (foreign id → identical 404) |
| `POST /notifications/read-all` | own only | Mark all read; audit-logged |
| `DELETE /notifications/{id}` | own only | Delete; audit-logged |
| `GET /notification-preferences` | authenticated (own) | Own in-app notification preferences |
| `PUT /notification-preferences` | authenticated (own) | Partial update; audit-logged |

## Continuous synchronization (Phase 15)
| Endpoint | Auth | Description |
|---|---|---|
| `GET /wazuh/sync/status` | `wazuh:read` | Scheduler state (runtime/boot enablement, leader, failures, next run), live tunnel TCP probe, persisted ingestion status |
| `POST /wazuh/sync/start` | `wazuh:sync` | Runtime-start scheduled sync (advisory-lock single instance; audited) |
| `POST /wazuh/sync/stop` | `wazuh:sync` | Runtime-stop; cancels task, releases lock (audited) |
| `POST /wazuh/sync/run-once` | `wazuh:sync` | One manual sync now (same path as `POST /integrations/wazuh/sync`) |

Boot default is `WAZUH_SYNC_ENABLED=false`; see `docs/wazuh-continuous-monitoring.md`
for tunnel commands, backoff settings and troubleshooting.

Generation events: `alert.new`/`alert.repeated_activity` (ingestion),
`incident.created|assigned|severity_increased|contained|resolved|false_positive|status_changed`,
`response.approval_required|approved|rejected|executed|failed|block_expired`,
`system.health_failed` (verified ingestion failure only). Notifications are
delivered in-app; Telegram remains a separate optional channel. Migration
`d4a6b8c3e5f7`; email delivery preference removed by `e52c8d6f4a91`.
