"""Reusable Phase 5 alert ingestion pipeline.

Indexer -> validate/normalize -> deduplicate -> PostgreSQL -> persisted stats.
This service is the single ingestion path used by the Phase 4 sync endpoint,
the Phase 5 ``POST /api/alerts/ingest`` endpoint and the background scheduler,
so all three share the same lock, deduplication and statistics behaviour.

Transactions are committed per fetched page (batch): a failure on a later page
never discards batches that already succeeded, and no single transaction is
held open for a whole run. Within a batch, insertion uses a savepoint with a
per-alert fallback, and the unique ``alerts.wazuh_alert_id`` constraint is the
final deduplication guard against concurrent writers.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import ConflictError
from app.integrations.wazuh.exceptions import WazuhError, not_configured
from app.integrations.wazuh.indexer import (
    WazuhIndexerClient,
    default_window,
    normalize_time_window,
)
from app.integrations.wazuh.normalization import NormalizedAlert
from app.models.ai_intelligence import DetectionRule
from app.models.alert import Alert
from app.models.system_status import SystemStatus
from app.schemas.alert import IngestionStatusResponse
from app.services.alert_ingestion.deduplicator import deduplication_key, unique_in_batch
from app.services.alert_ingestion.normalizer import (
    InvalidAlertDocument,
    normalize_for_ingestion,
)
from app.services.audit_service import record_audit_safely
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.services import notification_service
from app.services import correlation_service
from app.services.policy_engine.evaluator import evaluate_alert as evaluate_policies_for_alert
from app.services.response_engine import engine as response_engine

logger = logging.getLogger("air.alerts.ingestion")

INGESTION_LOCK = threading.Lock()
_RUN_LOCK = INGESTION_LOCK

STATUS_COMPONENT = "wazuh-alert-ingestion"

# Only engine-owned alert ids map to a registered detection rule. Web/Wazuh
# decoder ids are not silently counted against an unrelated Suricata rule.
_RULE_ENGINE_BY_SOURCE = {"suricata": "suricata", "wazuh": "wazuh"}


def _refresh_trigger_counts(session: Session, alerts: list[Alert]) -> int:
    """Update rule trigger counters from newly stored alerts (best effort)."""
    pairs = {
        (str(alert.rule_id), engine)
        for alert in alerts
        if alert.rule_id and (engine := _RULE_ENGINE_BY_SOURCE.get(str(alert.source_type or "")))
    }
    if not pairs:
        return 0
    # Lazy import avoids an ingestion <-> AI service import cycle at startup.
    from app.services.ai_intelligence.service import refresh_rule_trigger_counts

    refreshed = 0
    for rule_id, engine in pairs:
        rule = session.scalar(
            select(DetectionRule).where(
                DetectionRule.rule_id == rule_id, DetectionRule.engine == engine
            )
        )
        if rule is not None:
            refresh_rule_trigger_counts(session, rule)
            refreshed += 1
    return refreshed


@dataclass
class IngestionStats:
    started_at: datetime
    trigger: str = "manual"
    status: str = "running"
    fetched: int = 0
    processed: int = 0
    inserted: int = 0
    duplicates: int = 0
    invalid: int = 0
    failed: int = 0
    pages: int = 0
    window_start: datetime | None = None
    window_end: datetime | None = None
    completed_at: datetime | None = None
    error_summary: str | None = None
    _started_counter: float = field(default_factory=time.perf_counter, repr=False)

    @property
    def duration_ms(self) -> float:
        if self.completed_at is not None:
            delta = (self.completed_at - self.started_at).total_seconds() * 1000
            return round(max(delta, 0.0), 2)
        return round((time.perf_counter() - self._started_counter) * 1000, 2)


def is_running() -> bool:
    return INGESTION_LOCK.locked()


def _safe_error_summary(exc: BaseException) -> str:
    if isinstance(exc, WazuhError):
        return exc.category.value
    if isinstance(exc, SQLAlchemyError):
        return "database_error"
    return "internal_error"


def _resolve_window(
    request: Any, settings: Settings, now: datetime
) -> tuple[datetime, datetime]:
    since = getattr(request, "since", None)
    until = getattr(request, "until", None)
    if since is not None and until is not None:
        return normalize_time_window(
            since, until, max_window_hours=settings.wazuh_sync_max_window_hours
        )
    lookback = getattr(request, "lookback_minutes", None)
    if lookback is None:
        lookback = settings.wazuh_sync_lookback_minutes
    since, until = default_window(lookback_minutes=lookback, now=now)
    return normalize_time_window(
        since, until, max_window_hours=settings.wazuh_sync_max_window_hours
    )


def run_ingestion(
    session: Session,
    *,
    indexer_client: WazuhIndexerClient,
    request: Any = None,
    settings: Settings | None = None,
    trigger: str = "manual",
) -> IngestionStats:
    """Fetch, normalize, deduplicate and store alerts. Idempotent per run."""

    settings = settings or get_settings()
    if not settings.wazuh_indexer_configured:
        raise not_configured("Indexer")
    if not INGESTION_LOCK.acquire(blocking=False):
        raise ConflictError("An alert ingestion run is already in progress.")

    started = datetime.now(UTC)
    stats = IngestionStats(started_at=started, trigger=trigger)
    try:
        since, until = _resolve_window(request, settings, started)
        stats.window_start = since
        stats.window_end = until
        max_alerts = getattr(request, "max_alerts", None)
        if max_alerts is None:
            max_alerts = settings.wazuh_max_alerts_per_sync
        page_size = min(settings.wazuh_sync_page_size, max_alerts)

        _record_status(session, stats)

        offset = 0
        while stats.fetched < max_alerts:
            page_limit = min(page_size, max_alerts - stats.fetched)
            total, hits = indexer_client.search_alerts(
                since=since,
                until=until,
                limit=page_limit,
                offset=offset,
                sort_order="desc",
            )
            if not hits:
                break
            stats.pages += 1
            stats.fetched += len(hits)
            offset += len(hits)

            normalized: list[NormalizedAlert] = []
            for hit in hits:
                try:
                    normalized.append(normalize_for_ingestion(hit))
                except InvalidAlertDocument:
                    stats.invalid += 1

            unique, batch_duplicates = unique_in_batch(normalized)
            inserted_alerts, db_duplicates, insert_failed = _insert_batch(session, unique)
            stats.inserted += len(inserted_alerts)
            stats.duplicates += batch_duplicates + db_duplicates
            stats.failed += insert_failed
            stats.processed += len(normalized)

            # Commit per batch: completed pages survive a later upstream failure.
            session.commit()

            # Phase 23: keep AI rule trigger counters derived from real alerts.
            # Isolated so monitoring stats can never stop ingestion.
            if inserted_alerts:
                try:
                    _refresh_trigger_counts(session, inserted_alerts)
                    session.commit()
                except Exception:  # noqa: BLE001 - counters are best-effort
                    session.rollback()
                    logger.warning("Rule trigger counter refresh failed for an ingested batch.")

            # Phase 19: publish newly inserted alerts to live dashboard
            # subscribers. Best-effort; a hub failure never affects ingestion.
            if inserted_alerts:
                try:
                    from app.services.realtime_hub import hub, serialize_alert

                    for new_alert in inserted_alerts[:200]:
                        hub.publish_sync(serialize_alert(new_alert))
                except Exception:  # noqa: BLE001 - publishing is best-effort
                    session.rollback()
                    logger.warning("Realtime publication failed for an ingested batch.")

            # Phase 13: notify about newly inserted critical/high alerts.
            # Best-effort and isolated: a notification failure can never roll
            # back or stop ingestion (the batch is already committed).
            if inserted_alerts:
                try:
                    notification_service.notify_alerts_created(
                        session, inserted_alerts, settings=settings
                    )
                    session.commit()
                except Exception:  # noqa: BLE001 - isolate notification failures
                    session.rollback()
                    logger.warning("Notification generation failed for ingested alerts.")

            # Phase 16: opportunistic, deterministic incident correlation.
            # Disabled by default; never executes a firewall/response action.
            if settings.incident_auto_correlation_enabled and inserted_alerts:
                try:
                    correlation_service.correlate_alerts(
                        session, inserted_alerts, settings=settings
                    )
                    session.commit()
                except Exception:  # noqa: BLE001 - isolate correlation failures
                    session.rollback()
                    logger.warning("Automatic incident correlation failed for a batch.")

            # Phase 7: optionally evaluate newly inserted alerts. Failures are
            # recorded and never roll back or stop ingestion.
            if settings.policy_auto_evaluation_enabled and inserted_alerts:
                for inserted_alert in inserted_alerts:
                    try:
                        decision_row = evaluate_policies_for_alert(
                            session,
                            inserted_alert,
                            settings=settings,
                            trigger="automatic",
                        )
                        # Phase 9: apply the configured response mode. This is
                        # fail-closed (dry-run by default) and never executes
                        # unless every gate allows it.
                        response_engine.apply_decision(
                            session,
                            decision_row,
                            settings=settings,
                            actor=None,
                            firewall_client=UbuntuFirewallClient.from_settings(settings),
                        )
                        session.commit()
                    except Exception as exc:  # noqa: BLE001 - isolate policy failures
                        session.rollback()
                        logger.warning("Automatic policy evaluation failed for an alert.")
                        record_audit_safely(
                            session,
                            action="policy.evaluation_failed",
                            resource_type="policy_evaluation",
                            resource_id=str(inserted_alert.id),
                            details={"error_class": type(exc).__name__},
                        )

            if len(hits) < page_limit or offset >= total:
                break

        stats.status = "completed"
        stats.completed_at = datetime.now(UTC)
        _record_status(session, stats)
        return stats
    except BaseException as exc:  # noqa: BLE001 - record, then re-raise safely
        session.rollback()
        stats.status = "failed"
        stats.completed_at = datetime.now(UTC)
        stats.error_summary = _safe_error_summary(exc)
        stats.failed += max(0, stats.fetched - stats.processed - stats.invalid)
        _record_status(session, stats)
        # Phase 13: a failed run is a verified integration failure — notify
        # administrators (system:health). Best-effort; never masks the error.
        try:
            notification_service.notify_system_health(
                session,
                component="wazuh-alert-ingestion",
                detail="A Wazuh alert ingestion run failed; check Wazuh Manager/Indexer connectivity.",
                settings=settings,
            )
            session.commit()
        except Exception:  # noqa: BLE001 - isolate notification failures
            session.rollback()
            logger.warning("Notification generation failed for ingestion failure.")
        logger.warning(
            "Alert ingestion failed (trigger=%s, category=%s, fetched=%s, inserted=%s).",
            trigger,
            stats.error_summary,
            stats.fetched,
            stats.inserted,
        )
        raise
    finally:
        INGESTION_LOCK.release()


def _insert_batch(
    session: Session, alerts: list[NormalizedAlert]
) -> tuple[list[Alert], int, int]:
    """Insert new alerts. Returns ``(inserted_alerts, duplicates, failed)``."""

    if not alerts:
        return [], 0, 0

    identifiers = [deduplication_key(alert) for alert in alerts]
    existing = set(
        session.scalars(
            select(Alert.wazuh_alert_id).where(Alert.wazuh_alert_id.in_(identifiers))
        ).all()
    )

    selected: list[NormalizedAlert] = []
    duplicates = 0
    for alert in alerts:
        key = deduplication_key(alert)
        if key in existing:
            duplicates += 1
            continue
        existing.add(key)
        selected.append(alert)

    if not selected:
        return [], duplicates, 0

    models = [_to_model(alert) for alert in selected]
    try:
        with session.begin_nested():
            session.add_all(models)
            session.flush()
        return list(models), duplicates, 0
    except IntegrityError:
        # A concurrent writer inserted at least one of these IDs. The savepoint
        # was rolled back; retry per alert so the rest of the batch persists.
        logger.info("Alert insert conflict; retrying the batch per alert.")

    inserted_alerts: list[Alert] = []
    failed = 0
    for alert in selected:
        try:
            with session.begin_nested():
                model = _to_model(alert)
                session.add(model)
                session.flush()
            inserted_alerts.append(model)
        except IntegrityError:
            duplicates += 1
        except SQLAlchemyError:
            failed += 1
            logger.warning("Failed to insert one alert (database error).")
    return inserted_alerts, duplicates, failed


def _to_model(alert: NormalizedAlert) -> Alert:
    return Alert(
        wazuh_alert_id=alert.wazuh_alert_id,
        rule_id=alert.rule_id,
        rule_level=alert.rule_level,
        rule_description=alert.rule_description,
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        source_port=alert.source_port,
        destination_port=alert.destination_port,
        protocol=alert.protocol,
        agent_name=alert.agent_name,
        manager_name=alert.manager_name,
        decoder_name=alert.decoder_name,
        alert_timestamp=alert.alert_timestamp,
        raw_alert=alert.raw_alert,
        source_type=alert.source_type,
        alert_category=alert.alert_category,
        rule_groups=alert.rule_groups or None,
        http_method=alert.http_method,
        http_status_code=alert.http_status_code,
        request_path=alert.request_path,
        status="new",
    )


def _status_for_run(run_status: str) -> str:
    # system_status only allows ok/degraded/unavailable/unknown. The granular
    # run status (running/completed/failed) lives in the details JSON.
    return "degraded" if run_status == "failed" else "ok"


def _record_status(session: Session, stats: IngestionStats) -> None:
    """Persist the latest run into ``system_status`` (best effort)."""

    try:
        existing = session.scalar(
            select(SystemStatus).where(SystemStatus.component_name == STATUS_COMPONENT)
        )
        previous_details = existing.details if existing and isinstance(existing.details, dict) else {}
        last_successful = previous_details.get("last_successful_sync_at")
        if stats.status == "completed":
            last_successful = stats.completed_at.isoformat() if stats.completed_at else None

        details = {
            "status": stats.status,
            "trigger": stats.trigger,
            "started_at": stats.started_at.isoformat(),
            "completed_at": stats.completed_at.isoformat() if stats.completed_at else None,
            "last_successful_sync_at": last_successful,
            "fetched": stats.fetched,
            "processed": stats.processed,
            "inserted": stats.inserted,
            "duplicates": stats.duplicates,
            "invalid": stats.invalid,
            "failed": stats.failed,
            "pages": stats.pages,
            "window_start": stats.window_start.isoformat() if stats.window_start else None,
            "window_end": stats.window_end.isoformat() if stats.window_end else None,
            "error_summary": stats.error_summary,
        }
        now = datetime.now(UTC)
        if existing is None:
            session.add(
                SystemStatus(
                    component_name=STATUS_COMPONENT,
                    status=_status_for_run(stats.status),
                    last_checked=now,
                    details=details,
                )
            )
        else:
            existing.status = _status_for_run(stats.status)
            existing.last_checked = now
            existing.details = details
        session.commit()
    except Exception:  # noqa: BLE001 - statistics must never break ingestion
        session.rollback()
        logger.warning("Failed to persist ingestion statistics.")


def _int_or_none(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _dt_or_none(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def get_ingestion_status(session: Session) -> IngestionStatusResponse:
    """Return the latest persisted ingestion state, if any run was recorded."""

    row = session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == STATUS_COMPONENT)
    )
    if row is None:
        return IngestionStatusResponse(running=is_running())
    details = row.details if isinstance(row.details, dict) else {}
    return IngestionStatusResponse(
        running=is_running(),
        status=details.get("status") if isinstance(details.get("status"), str) else None,
        trigger=details.get("trigger") if isinstance(details.get("trigger"), str) else None,
        started_at=_dt_or_none(details.get("started_at")),
        completed_at=_dt_or_none(details.get("completed_at")),
        last_successful_sync_at=_dt_or_none(details.get("last_successful_sync_at")),
        fetched=_int_or_none(details.get("fetched")),
        processed=_int_or_none(details.get("processed")),
        inserted=_int_or_none(details.get("inserted")),
        duplicates=_int_or_none(details.get("duplicates")),
        invalid=_int_or_none(details.get("invalid")),
        failed=_int_or_none(details.get("failed")),
        pages=_int_or_none(details.get("pages")),
        window_start=_dt_or_none(details.get("window_start")),
        window_end=_dt_or_none(details.get("window_end")),
        error_summary=details.get("error_summary")
        if isinstance(details.get("error_summary"), str)
        else None,
    )
