# Incident management (Phase 6)

Phase 6 turns ingested alerts into manageable security incidents:

```text
Stored Wazuh alerts (Phase 5)
    → create incident (manual, or from one/many alerts)
    → associate / remove alerts (originals preserved)
    → set severity + type, assign analyst/operator/admin
    → investigate with append-only notes
    → resolve (summary required) → close; reopen rules enforced
    → full timeline from the existing audit log
```

No firewall execution, IP blocking or automated response is performed.
No duplicate incident/alert tables were created; the Phase 2 models are reused.

## Incident lifecycle

Statuses: `new`, `open`, `investigating`, `resolved`, `closed`
(the Phase 2 `contained` value is retired by migration `c6e8b3d5a729`;
containment belongs to later response phases, not the incident lifecycle).

Allowed transitions (enforced in the backend, `app/services/incident_service.py`):

| From | To |
|---|---|
| new | open, investigating |
| open | investigating, resolved |
| investigating | open, resolved |
| resolved | closed, investigating (reopen) |
| closed | investigating (**administrator only**, explicit reopen) |

Rules:

- Invalid transitions (including same-status no-ops) return `422`.
- Resolving requires a resolution summary (request body, or one already
  stored) and sets `resolved_at`.
- Closing sets `closed_at`. Reopening clears `resolved_at`/`closed_at`
  (the summary is kept as history) and is recorded in the timeline.
- Every transition is audit-logged with from/to metadata.

## Severity model

Levels: `low`, `medium`, `high`, `critical` (validated by enum + DB check).

Optional suggestion mapping from Wazuh rule levels, used only when creating
an incident from alerts **without** an explicit severity (highest associated
alert wins):

| Rule level | Suggested severity |
|---|---|
| 12–15 | critical |
| 10–11 | high |
| 7–9 | medium |
| 0–6 | low |

Default without alerts or suggestion: `medium`. A manually set severity is
never silently overwritten by later alert association. Severity changes via
`PUT` are recorded in the timeline with from/to values.

## Incident numbers

`incidents.incident_number` is a unique human-readable ID like
`INC-2026-000001`, generated from the PostgreSQL sequence
`incident_number_seq` (`nextval`), formatted with the UTC year:
`INC-<year>-<seq:06d>`. This is concurrency-safe (no count-then-increment);
sequence values may skip after rolled-back transactions, which is expected.
The UUID `id` remains the primary key.

## Alert association

- Incidents ↔ alerts is many-to-many (Phase 2 `incident_alerts`). **Design
  decision:** one alert may belong to several incidents (correlation views);
  duplicate links to the *same* incident are prevented and counted.
- Association accepts a list of alert UUIDs and/or Wazuh IDs in one request;
  all are resolved first — a missing alert rejects the whole request (`422`)
  with no partial changes.
- Removing an association deletes only the link row; the alert record is
  preserved. Removing a non-linked association returns `404`.
- `first_seen`/`last_seen` are recomputed as min/max associated alert
  timestamps on associate/remove (when alerts remain; otherwise the last
  known values are retained).
- Associate/remove events are timeline-recorded.

## Assignment rules

- Assignable: existing **active** users with an `administrator`, `analyst`
  or `operator` role. Inactive, nonexistent or viewer-only users → `422`.
- Requires the `incidents:assign` permission (Administrator, Analyst in the
  current Phase 3 policy). Operators cannot assign.
- Setting `assigned_user_id` at creation also requires `incidents:assign`.
- Unassign with `{"assigned_user_id": null}`. Changes are audit-recorded.
- `GET /api/incidents/assignable-users` lists assignable users (safe fields
  only) for assignment pickers.

## Investigation notes

Append-only notes (`incident_notes` table): `id`, `incident_id`,
`author_user_id` (SET NULL on user deletion — notes survive), `content`
(1–5000 chars after trimming), timestamps. There are no edit/delete
endpoints; authorship is always recorded from the authenticated session.
Notes may be added by `incidents:update` holders and by Operators
(operational notes); Viewers are read-only. Note content is rendered as
text (React escaping) and is **not** copied into audit/timeline details.

## Timeline

Backed by the existing append-oriented `audit_logs` table
(`resource_type = 'incident'`, `resource_id = <incident uuid>`), so there is
one history store, not two. Events include the actor, timestamp and safe
change metadata: created, updated (incl. severity from/to), status changed,
assigned/unassigned, alerts associated/removed, note added. Timeline order
is chronological; normal users cannot alter historical records (no mutation
endpoints exist for audit rows).

## API endpoints

All require authentication; reads require `incidents:read`.

| Endpoint | Permission | Description |
|---|---|---|
| `GET /api/incidents` | read | Filters: `search`, `severity`, `status`, `incident_type`, `source_ip`, `assigned_user_id`, `start_time`, `end_time`, `page`, `page_size` (≤100), `sort_by`, `sort_order` |
| `GET /api/incidents/statistics` | read | Totals by status/severity, unassigned, created-in-range (SQL aggregation) |
| `GET /api/incidents/assignable-users` | assign | Users that can be assigned |
| `GET /api/incidents/{id}` | read | Detail: incident + alert summaries + notes + timeline + `allowed_statuses` |
| `POST /api/incidents` | create | Manual creation; optional `alert_ids`, `assigned_user_id`, suggested severity |
| `PUT /api/incidents/{id}` | update | Permitted fields only (title, description, severity, type, IPs, protocol, detection source, resolution summary) |
| `PATCH /api/incidents/{id}/status` | update | Lifecycle transitions; summary required to resolve |
| `PATCH /api/incidents/{id}/assign` | assign | Assign/unassign |
| `POST /api/incidents/{id}/alerts` | update | Associate alerts (list) |
| `DELETE /api/incidents/{id}/alerts/{alert_id}` | update | Remove association (alert preserved) |
| `GET /api/incidents/{id}/notes` | read | Notes, oldest first |
| `POST /api/incidents/{id}/notes` | update* | Append a note (*or Operator role) |
| `GET /api/incidents/{id}/timeline` | read | Paginated chronological events |

### RBAC summary (existing Phase 3 policy, unchanged)

- **Administrator**: everything, incl. reopening closed incidents.
- **Analyst**: read, create, update, assign, associate, notes, status.
- **Operator**: read + append operational notes. No update/assign/status.
- **Viewer**: read only.

## Frontend

- `/incidents` — statistics cards, create form (when permitted), filters,
  paginated table (number, title, severity, status, type, source IP,
  assignee, first/last seen, created).
- `/incidents/{id}` — overview, status/assign/edit panels (permission-gated),
  associated alerts (remove + associate), append-only notes, timeline.
- Mutations go through CSRF-protected BFF routes
  (`/api/incidents...`) to FastAPI; the browser never holds tokens or
  database/Wazuh credentials. Loading, empty, error and success states are
  implemented; important status changes ask for confirmation.

## Database migration

Revision `c6e8b3d5a729` (`phase_6_incident_management`, down from
`a1c5e7f9b2d4`):

- creates sequence `incident_number_seq`
- adds nullable columns to `incidents`: `incident_number` (unique),
  `destination_ip`, `protocol`, `detection_source`, `resolution_summary`,
  `closed_at`, `created_by_id`, `updated_by_id`
- replaces the status check constraint with the Phase 6 lifecycle values
  (the table held no `contained` rows)
- creates append-only `incident_notes` (+ indexes)

Downgrade reverses all of the above. The test suite applies migrations to
the disposable `_test` database automatically.

> **Manual step requiring approval:** apply the migration to the development
> database with `python -m alembic upgrade head` from `backend/` (approved
> and applied during Phase 6 live verification).

## Testing

```powershell
# PostgreSQL-backed (TEST_DATABASE_URL must end in _test; never use the dev DB):
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<pw>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest tests/test_incidents.py tests/test_database_schema.py -q
```

Coverage: CRUD/list/filter/pagination/statistics, lifecycle (valid/invalid,
summary rule, resolve/reopen/close, admin-only closed reopen), association
(multi, duplicate, missing, removal-preserves-alert, first/last seen),
assignment (active/role validation, unassign, RBAC), notes (authorship,
length, operator notes, append-only), timeline chronology, and
unauthenticated/forbidden security cases. Audit events are asserted.

## Known limitations

- Incident numbers may skip values after rollbacks (sequence semantics).
- No incident deletion endpoint (history preservation by design).
- Closed incidents can only be reopened by administrators.
- Timeline in the detail payload is complete (unbounded); very long-lived
  incidents should use the paginated `/timeline` endpoint.
- No automated incident creation from alerts/rules — creation is manual or
  alert-assisted in this phase; correlation/automation belongs to later phases.
