"""Deterministic automatic incident correlation (Phase 16).

Groups repeated alerts from the same source IP and rule within a configurable
window into one incident. It is intentionally conservative and additive:

* disabled by default (``INCIDENT_AUTO_CORRELATION_ENABLED=false``),
* only groups alerts at/above the configured Wazuh rule-level threshold,
* preserves every alert, links rather than copies them, and never deletes,
* reuses an open correlated incident instead of creating duplicates,
* records the exact criteria/rationale in the incident and audit log,
* never creates or executes a firewall/response action.

Manual analysts can edit/relink incidents afterwards through the existing
incident APIs.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.alert import Alert
from app.models.enums import IncidentStatus
from app.models.incident import Incident
from app.services import notification_service
from app.services.audit_service import record_audit
from app.services.incident_service import _next_incident_number, suggest_severity

logger = logging.getLogger("air.correlation")

_OPEN_STATUSES = {
    IncidentStatus.NEW.value,
    IncidentStatus.OPEN.value,
    IncidentStatus.INVESTIGATING.value,
    IncidentStatus.CONTAINED.value,
}
_SEVERITY_ORDER = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class CorrelationResult:
    key: str
    incident_id: str
    created: bool
    alert_count: int
    reason: str


def _max_severity(alerts: list[Alert]) -> str:
    return max(
        (suggest_severity(int(alert.rule_level)) for alert in alerts),
        key=lambda value: _SEVERITY_ORDER[value],
    )


def _window_alerts(session: Session, alert: Alert, *, settings: Settings) -> list[Alert]:
    if alert.source_ip is None:
        return []
    start = alert.alert_timestamp - timedelta(
        seconds=int(settings.incident_correlation_window_seconds)
    )
    return list(
        session.scalars(
            select(Alert)
            .where(
                Alert.source_ip == str(alert.source_ip),
                Alert.rule_id == alert.rule_id,
                Alert.rule_level >= int(settings.incident_correlation_severity_threshold),
                Alert.alert_timestamp >= start,
                Alert.alert_timestamp <= alert.alert_timestamp,
            )
            .order_by(Alert.alert_timestamp.asc())
        ).all()
    )


def _open_incident(session: Session, key: str) -> Incident | None:
    return session.scalar(
        select(Incident)
        .where(
            Incident.correlation_key == key,
            Incident.status.in_(sorted(_OPEN_STATUSES)),
        )
        .order_by(Incident.last_seen.desc())
        .limit(1)
    )


def _audit(
    session: Session,
    *,
    incident: Incident,
    actor: Any | None,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action="incident.auto_correlated",
        resource_type="incident",
        resource_id=str(incident.id),
        user_id=getattr(actor, "id", None),
        ip_address=ip_address,
        details=details,
    )


def correlate_group(
    session: Session,
    alerts: list[Alert],
    *,
    settings: Settings | None = None,
    actor: Any | None = None,
    ip_address: str | None = None,
) -> CorrelationResult | None:
    settings = settings or get_settings()
    if not alerts:
        return None

    representative = max(alerts, key=lambda item: item.alert_timestamp)
    if representative.source_ip is None:
        return None
    if int(representative.rule_level) < int(
        settings.incident_correlation_severity_threshold
    ):
        return None

    window = _window_alerts(session, representative, settings=settings)
    alert_ids = {str(alert.id) for alert in window}
    if len(window) < int(settings.incident_correlation_min_alerts):
        return None

    key = f"corr:{representative.source_ip}:{representative.rule_id}"
    severity = _max_severity(window)
    first_seen = min(alert.alert_timestamp for alert in window)
    last_seen = max(alert.alert_timestamp for alert in window)
    metadata = {
        "criteria": {
            "window_seconds": int(settings.incident_correlation_window_seconds),
            "min_alerts": int(settings.incident_correlation_min_alerts),
            "severity_threshold": int(settings.incident_correlation_severity_threshold),
        },
        "source_ip": str(representative.source_ip),
        "rule_id": representative.rule_id,
        "rule_level": int(representative.rule_level),
        "alert_count": len(window),
        "alert_ids": sorted(alert_ids),
        "window_start": first_seen.isoformat(),
        "window_end": last_seen.isoformat(),
    }
    reason = (
        f"{len(window)} alerts for rule {representative.rule_id} from "
        f"{representative.source_ip} within "
        f"{int(settings.incident_correlation_window_seconds)}s."
    )

    incident = _open_incident(session, key)
    if incident is not None:
        existing_ids = {str(alert.id) for alert in incident.alerts}
        new_alerts = [alert for alert in window if str(alert.id) not in existing_ids]
        for alert in new_alerts:
            incident.alerts.append(alert)
        incident.first_seen = min(incident.first_seen, first_seen)
        incident.last_seen = max(incident.last_seen, last_seen)
        if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER.get(incident.severity, 0):
            incident.severity = severity
        incident.updated_by_id = getattr(actor, "id", None)
        merged_metadata = dict(incident.correlation_metadata or {})
        merged_metadata.update(metadata)
        merged_metadata["alert_count"] = len(incident.alerts)
        incident.correlation_metadata = merged_metadata
        incident.correlation_reason = reason
        session.flush()
        _audit(
            session,
            incident=incident,
            actor=actor,
            ip_address=ip_address,
            details={"created": False, "key": key, "added": len(new_alerts), **metadata},
        )
        session.flush()
        return CorrelationResult(
            key=key,
            incident_id=str(incident.id),
            created=False,
            alert_count=len(incident.alerts),
            reason=reason,
        )

    incident = Incident(
        title=f"Correlated activity: rule {representative.rule_id} from {representative.source_ip}"
        [:255],
        description=(
            f"Automatically correlated by deterministic criteria: {reason} "
            "All contributing alerts are preserved and linked; no response action was executed."
        ),
        severity=severity,
        status=IncidentStatus.NEW.value,
        source_ip=str(representative.source_ip),
        protocol=representative.protocol,
        incident_type=(representative.alert_category or "correlated_activity")[:64],
        detection_source=representative.source_type,
        first_seen=first_seen,
        last_seen=last_seen,
        created_by_id=getattr(actor, "id", None),
        updated_by_id=getattr(actor, "id", None),
        correlation_key=key,
        correlation_reason=reason,
        correlation_metadata=metadata,
        auto_created=True,
    )
    incident.incident_number = _next_incident_number(session)
    incident.alerts = list(window)
    session.add(incident)
    session.flush()
    _audit(
        session,
        incident=incident,
        actor=actor,
        ip_address=ip_address,
        details={"created": True, "key": key, **metadata},
    )
    session.flush()
    notification_service.notify_incident_created(session, incident, actor)
    return CorrelationResult(
        key=key,
        incident_id=str(incident.id),
        created=True,
        alert_count=len(window),
        reason=reason,
    )


def correlate_alerts(
    session: Session,
    alerts: list[Alert],
    *,
    settings: Settings | None = None,
    actor: Any | None = None,
    ip_address: str | None = None,
) -> list[CorrelationResult]:
    """Correlate a batch of freshly ingested alerts. Never raises to callers."""

    settings = settings or get_settings()
    if not settings.incident_auto_correlation_enabled or not alerts:
        return []

    groups: dict[tuple[str, str], list[Alert]] = {}
    for alert in alerts:
        if alert.source_ip is None:
            continue
        if int(alert.rule_level) < int(settings.incident_correlation_severity_threshold):
            continue
        key = (str(alert.source_ip), alert.rule_id)
        groups.setdefault(key, []).append(alert)

    results: list[CorrelationResult] = []
    for group in groups.values():
        try:
            result = correlate_group(
                session,
                group,
                settings=settings,
                actor=actor,
                ip_address=ip_address,
            )
            if result is not None:
                results.append(result)
        except Exception as exc:  # noqa: BLE001 - isolate correlation failures
            logger.warning(
                "Automatic incident correlation failed error=%s", type(exc).__name__
            )
            session.rollback()
    return results
