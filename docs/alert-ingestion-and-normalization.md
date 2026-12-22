# Alert ingestion and normalization (Phase 5)

Phase 5 turns the Phase 4 Wazuh sync into a complete, reusable pipeline:

```text
Wazuh Indexer (configured wazuh-alerts-* pattern only)
    → fetch paged alert documents
    → validate + normalize (Suricata / Nginx / generic Wazuh)
    → deduplicate (stable document ID, else deterministic fingerprint)
    → insert new rows into PostgreSQL alerts (raw JSON preserved)
    → persist run statistics in system_status
    → serve stored alerts via FastAPI (/api/alerts)
    → render the Next.js SOC Alerts page (FastAPI only, never direct to Wazuh)
```

No Docker, Celery or Redis is used. No Ubuntu configuration is modified by the
application. Existing alert rows are never deleted or overwritten.

## Code layout

| Module | Responsibility |
|---|---|
| `backend/app/integrations/wazuh/normalization.py` | Strict Phase 4 normalizer (live search). Maps fields, validates IPs (Python `ipaddress`) and ports (1–65535), normalizes timestamps to UTC and protocol names to lowercase, preserves the full `_source` document in `raw_alert`. |
| `backend/app/services/alert_ingestion/normalizer.py` | Ingestion wrapper: fingerprint fallback for ID-less documents plus re-validation. |
| `backend/app/services/alert_ingestion/validator.py` | `validate_ip`, `validate_port`, `validate_http_status`, `validate_normalized`. |
| `backend/app/services/alert_ingestion/deduplicator.py` | Stable-ID extraction, fingerprint computation, in-batch dedupe. |
| `backend/app/services/alert_ingestion/ingestion_service.py` | The pipeline: paging, per-batch commits, savepoint inserts, overlap lock, persisted statistics (`system_status` component `wazuh-alert-ingestion`). |
| `backend/app/services/alert_service.py` | Stored-alert list/detail queries and DTO conversion. |
| `backend/app/api/routes/alerts.py` | `GET /api/alerts`, `GET /api/alerts/{id}`, `POST /api/alerts/ingest`, `GET /api/alerts/ingestion/status`. |
| `backend/app/services/wazuh_service.py` | Phase 4 endpoints. `sync_wazuh_alerts` now delegates to the same ingestion pipeline (response contract unchanged). |
| `backend/app/services/wazuh_scheduler.py` | Opt-in in-process scheduler; runs ingestion with `trigger="scheduled"`. |

## Wazuh alert document structure

Documents are OpenSearch hits from the configured alert index. The pipeline
reads `_source` fields such as:

- `@timestamp` / `timestamp`
- `id` (stable alert ID) or the hit `_id`
- `rule.{id, level, description, groups}`
- `agent.{id, name, ip}`, `manager.name`, `decoder.name`
- `location`, `full_log`
- `data.*` (source-specific fields, see mappings below)

The complete `_source` document is stored verbatim in `alerts.raw_alert`
(JSONB). Unknown fields are never discarded. Alert text is treated as data
only — it is never executed or interpreted as instructions.

### Suricata mapping

Suricata alerts arrive through the Wazuh `suricata` decoder. Network fields
are read from `data` (including nested `data.alert`), accepting the common
aliases `srcip`/`src_ip`, `dstip`/`dst_ip`/`dest_ip`, `srcport`/`src_port`,
`dstport`/`dst_port`/`dest_port` and `protocol`/`proto`:

| Normalized field | Source |
|---|---|
| `source_type` | `suricata` (decoder name, rule group, or a `data.alert.signature` presence) |
| `alert_category` | `data.alert.category` (aliases: `alert_category`, `classification`) |
| `source_ip` / `destination_ip` / ports / `protocol` | `data` network fields above |

### Nginx mapping

Nginx web alerts are identified by the `nginx` decoder/rule group
(`source_type = nginx`). HTTP fields are read from `data` when present:

| Normalized field | Source aliases |
|---|---|
| `http_method` | `http_method`, `request_method`, `httpMethod`, `method` (upper-cased, letters only) |
| `http_status_code` | `http_status`, `http_status_code`, `status_code`, `status` (integer 100–599) |
| `request_path` | `url`, `request_path`, `request_uri`, `path`, `uri` (max 1024 chars) |
| `source_ip` | `data.srcip` / `src_ip` (client IP) |

## Normalization rules

- Timestamps are parsed as ISO 8601, converted to timezone-aware UTC.
  Missing/invalid timestamps make the document invalid (counted, skipped).
- IPs are validated with Python's `ipaddress` module (IPv4 and IPv6; bracketed
  IPv6 is unwrapped). Invalid IPs become `NULL` rather than failing the alert.
- Ports must be integers in **1–65535**; anything else becomes `NULL`.
- Protocol names are lower-cased and restricted to `[a-z0-9_.-]{1,16}`.
- Rule level must be an integer in **0–15** (Wazuh range), otherwise the
  document is invalid. Severity buckets: low 0–3, medium 4–7, high 8–11,
  critical 12–15.
- Rule groups are trimmed, lower-cased, de-duplicated (max 50).
- Missing `agent`/`manager`/`decoder` objects yield `NULL` fields and an
  inferred `source_type` (`suricata`/`nginx`/`wazuh`/`unknown`).
- Malformed documents (not an object, no `_source`, no usable rule/timestamp)
  are counted as `invalid` and skipped; one bad document never aborts a batch.

## Deduplication strategy

Primary key: the stable Wazuh document ID (`_source.id`, else hit `_id`),
stored in the unique `alerts.wazuh_alert_id` column.

Fallback fingerprint: when no stable ID exists, a SHA-256 fingerprint
(`fp-<hex>`) is computed over stable attributes (timestamp, rule id/level/
description, agent, manager, decoder, location, network fields, full log).
See `deduplicator.py` for the exact canonical form.

Database-level guarantee: insertion does not rely only on a pre-check. Each
batch first filters already-stored IDs, then inserts inside a savepoint; on
`IntegrityError` (a concurrent writer won the race) it retries per alert so
the remaining rows still persist. Duplicate attempts that lose the race are
counted as duplicates. Existing rows are never updated or deleted by
ingestion, preserving analyst triage state (`status`).

Known limitations of the fingerprint fallback:

- Two distinct alerts sharing *every* fingerprinted attribute would merge.
  Such documents are indistinguishable from a redelivery, and only the
  duplicate insert is skipped — the original row is kept.
- If Wazuh re-emits the same event with a different timestamp/log line, the
  fingerprint changes and a second row is created. The stable-ID path is
  unaffected.
- In practice almost all indexer documents carry `_source.id`.

## Database schema

Phase 5 reuses the Phase 2 `alerts` table and adds optional nullable columns
via Alembic revision `a1c5e7f9b2d4` (`phase_5_alert_ingestion_fields`):

| Column | Type | Notes |
|---|---|---|
| `source_type` | `varchar(32)` | `suricata` / `nginx` / `wazuh` / `unknown`; indexed |
| `alert_category` | `varchar(128)` | e.g. Suricata category |
| `rule_groups` | `jsonb` | normalized rule groups |
| `http_method` | `varchar(16)` | Nginx/HTTP method |
| `http_status_code` | `integer` | check constraint 100–599 |
| `request_path` | `text` | URL/path from web alerts |

The migration is additive and non-destructive: existing rows keep `NULL` in
the new columns (values remain derivable from `raw_alert`). The downgrade
drops the columns and index.

> **Manual step requiring approval:** before using the new columns against the
> development database, run `python -m alembic upgrade head` from `backend/`.
> The test suite applies migrations automatically to the disposable `_test`
> database only.

Ingestion statistics are persisted in the existing `system_status` table
(component `wazuh-alert-ingestion`, details JSON): `status`
(`running`/`completed`/`failed`), `trigger`, `started_at`, `completed_at`,
`last_successful_sync_at`, `fetched`, `processed`, `inserted`, `duplicates`,
`invalid`, `failed`, `pages`, window bounds and a safe `error_summary`
(category only — never credentials or upstream bodies). No new table was
needed.

## API endpoints

All endpoints require authentication. Reads need `alerts:read`; ingestion
needs `wazuh:sync` (Administrator/Operator).

| Endpoint | Description |
|---|---|
| `GET /api/alerts` | Stored alerts with filters: `start_time`, `end_time`, `rule_level_min/max`, `source_ip`, `destination_ip`, `agent_name`, `rule_id`, `protocol`, `status`, `source_type`, `page`, `page_size` (max 100), `sort_by` (`alert_timestamp`/`rule_level`/`created_at`), `sort_order`. Response includes `severity_counts` (same filters except level range). |
| `GET /api/alerts/{alert_id}` | Full stored alert by internal UUID or Wazuh ID, including `raw_alert`. `404` when unknown. |
| `POST /api/alerts/ingest` | Manual ingestion. Body: `lookback_minutes` and/or `max_alerts`, or both `since`/`until`. Returns the safe run result. `409` when a run is already active. |
| `GET /api/alerts/ingestion/status` | Latest persisted run: running flag, last successful sync, counters, error summary. |

The Phase 4 endpoint `POST /api/integrations/wazuh/sync` remains available
and runs the same pipeline (its response contract is unchanged).

### Example

```powershell
# Manual ingestion of the last 60 minutes (token from your normal login flow;
# never put Wazuh credentials in shell history or scripts).
$body = @{ lookback_minutes = 60; max_alerts = 200 } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/alerts/ingest `
  -Headers @{ Authorization = "Bearer $token" } -ContentType application/json -Body $body
```

## Scheduling configuration

Background ingestion reuses the Phase 4 in-process scheduler — no Celery,
Redis or Docker. It runs at most one task per API process, waits one interval
before the first run, skips runs while another ingestion is active, records
failures in `system_status`, and is cancelled cleanly on shutdown.

| Variable | Default | Meaning |
|---|---|---|
| `WAZUH_SYNC_ENABLED` | `false` | Enable scheduled ingestion |
| `WAZUH_SYNC_INTERVAL_SECONDS` | `300` | Polling interval (30–86400) |
| `WAZUH_SYNC_LOOKBACK_MINUTES` | `60` | Default fetch window per run |
| `WAZUH_SYNC_MAX_WINDOW_HOURS` | `24` | Maximum allowed window |
| `WAZUH_SYNC_PAGE_SIZE` | `200` | Indexer page size per batch (commit boundary) |
| `WAZUH_MAX_ALERTS_PER_SYNC` | `1000` | Hard cap per run (1–10000) |

Limitation: with multiple Uvicorn workers each process would schedule its own
runs. The database unique constraint still prevents duplicate alert rows, but
runs may overlap between processes. Keep a single API worker, or move
scheduling to an external runner, until a distributed lock exists. Manual
ingestion (`POST /api/alerts/ingest`) works independently of the scheduler.

## Error handling

- Invalid documents are counted (`invalid`) and skipped per document.
- Per-batch commits: if a later page fails, earlier batches stay stored, the
  run is recorded as `failed` with a safe category in `error_summary`
  (`timeout`, `tls_error`, `database_error`, …), and the lock is released.
- Overlapping runs (manual or scheduled) are rejected/skipped with `409` /
  a log line — never queued unboundedly.
- API errors use the existing safe envelope; no stack traces, SQL,
  credentials or connection strings are returned.

## Frontend

`/alerts` (SOC Alerts) shows severity summary cards, ingestion status
(connected/disconnected, last successful run, inserted/duplicate/invalid
counters, error state), filters (severity, date range, IPs, agent, protocol,
status, source type), a paginated stored-alert table and an alert detail
panel with normalized fields and the original JSON. Data flows browser →
Next.js BFF/server components → FastAPI only. Ingestion from the page uses
the existing CSRF-protected BFF route (`POST /api/alerts/ingest`).

## Testing

```powershell
# Unit tests (no database or live Wazuh required):
.\.venv\Scripts\python.exe -m pytest tests/test_alert_ingestion.py tests/test_wazuh_clients.py -q

# Full suite against a disposable PostgreSQL database (name must end in _test;
# migrations are applied automatically). Never use the development database:
$env:TEST_DATABASE_URL = 'postgresql+psycopg://air_user:<pw>@127.0.0.1:5432/automated_incident_response_test'
.\.venv\Scripts\python.exe -m pytest -q
```

Without `TEST_DATABASE_URL` the PostgreSQL integration tests are skipped, so
the standard suite never needs a live Ubuntu/Wazuh server.

## Known limitations

- Stock Wazuh certificates only cover `localhost`/`127.0.0.1`; see
  [`wazuh-integration.md`](wazuh-integration.md) for the SSH-tunnel vs
  certificate-regeneration options. Ingestion runs only when the backend can
  reach the Indexer over verified TLS.
- Fingerprint fallback labelling/merging caveats above.
- Rows ingested before the Phase 5 migration have `NULL` in the new columns.
- Scheduler is single-process only (see above).
- `raw_alert` can be large; list endpoints omit it, detail endpoints include
  it only for the requested alert.
