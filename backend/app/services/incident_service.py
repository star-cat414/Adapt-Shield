"""Phase 6 incident management business logic.

Incident numbers are generated from a PostgreSQL sequence
(``incident_number_seq``) formatted as ``INC-<utc-year>-<seq:06d>`` — safe
under concurrent creation without count-then-increment races (sequence
values may skip after rollbacks, which is expected).

The incident timeline is backed by the existing ``audit_logs`` table
(``resource_type = 'incident'``): every mutation records one audit event with
safe change metadata here, and the timeline endpoint reads them back in
chronological order. Notes are append-only (no update/delete endpoints).

Flush/commit ownership: service functions flush but do not commit; routes
commit once after building the response DTO, so a failure rolls the whole
mutation (including its audit row) back.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import ColumnExpressionArgument, func, select, text
from sqlalchemy.orm import Session

from app.core.exceptions import BusinessRuleError, ConflictError, NotFoundError, PermissionDeniedError
from app.core.permissions import Permission, permissions_for_roles
from app.models.alert import Alert
from app.models.associations import incident_alerts
from app.models.audit_log import AuditLog
from app.models.enums import IncidentSeverity, IncidentStatus
from app.models.incident import Incident
from app.models.incident_evidence import IncidentEvidence
from app.models.incident_note import IncidentNote
from app.models.response_action import ResponseAction
from app.models.role import Role
from app.models.user import User
from app.schemas.alert import StoredAlertSummary
from app.schemas.incident import (
    AssignableUser,
    IncidentAssignee,
    IncidentDetail,
    IncidentListResponse,
    IncidentNoteRead,
    IncidentStatistics,
    IncidentSummary,
    IncidentUpdateRequest,
    TimelineEvent,
    TimelineResponse,
)
from app.services.alert_ingestion.validator import validate_ip
from app.services.alert_service import alert_to_summary
from app.services.audit_service import record_audit
from app.services import notification_service

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    IncidentStatus.NEW.value: frozenset({IncidentStatus.OPEN.value, IncidentStatus.INVESTIGATING.value, IncidentStatus.FALSE_POSITIVE.value}),
    IncidentStatus.OPEN.value: frozenset({IncidentStatus.INVESTIGATING.value, IncidentStatus.CONTAINED.value, IncidentStatus.RESOLVED.value, IncidentStatus.FALSE_POSITIVE.value}),
    IncidentStatus.INVESTIGATING.value: frozenset({IncidentStatus.OPEN.value, IncidentStatus.CONTAINED.value, IncidentStatus.RESOLVED.value, IncidentStatus.FALSE_POSITIVE.value}),
    IncidentStatus.CONTAINED.value: frozenset({IncidentStatus.RESOLVED.value, IncidentStatus.INVESTIGATING.value, IncidentStatus.FALSE_POSITIVE.value}),
    IncidentStatus.RESOLVED.value: frozenset({IncidentStatus.CLOSED.value, IncidentStatus.INVESTIGATING.value}),
    IncidentStatus.CLOSED.value: frozenset({IncidentStatus.INVESTIGATING.value}),
    IncidentStatus.FALSE_POSITIVE.value: frozenset({IncidentStatus.INVESTIGATING.value}),
}

# Investigation progress by status (display aid; lifecycle rules above remain
# the source of truth). "open" is the retained Phase 6 working state.
PROGRESS_BY_STATUS: dict[str, int] = {
    "new": 10,
    "open": 25,
    "investigating": 60,
    "contained": 85,
    "resolved": 100,
    "closed": 100,
    "false_positive": 100,
}

ASSIGNABLE_ROLES = frozenset({"administrator", "analyst", "operator"})

_SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

ALLOWED_SORTS = ("created_at", "updated_at", "first_seen", "last_seen", "title", "severity", "status")


@dataclass(frozen=True)
class IncidentFilters:
    search: str | None = None
    severity: str | None = None
    status: str | None = None
    incident_type: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    assigned_user_id: uuid.UUID | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    page: int = 1
    page_size: int = 20
    sort_by: str = "created_at"
    sort_order: Literal["asc", "desc"] = "desc"


def suggest_severity(rule_level: int) -> str:
    """Documented default Wazuh rule-level → incident severity mapping.

    12–15 critical, 10–11 high, 7–9 medium, 0–6 low. This only *suggests* a
    severity at creation time; a manually set severity is never overwritten.
    """

    if rule_level >= 12:
        return "critical"
    if rule_level >= 10:
        return "high"
    if rule_level >= 7:
        return "medium"
    if rule_level >= 1:
        return "low"
    return "informational"


def _derived_severity(alerts: list[Alert]) -> str | None:
    if not alerts:
        return None
    return max(
        (suggest_severity(int(alert.rule_level)) for alert in alerts),
        key=lambda value: _SEVERITY_ORDER[value],
    )


def _next_incident_number(session: Session) -> str:
    sequence_value = session.execute(text("SELECT nextval('incident_number_seq')")).scalar_one()
    return f"INC-{datetime.now(UTC).year}-{int(sequence_value):06d}"


def _audit(
    session: Session,
    *,
    action: str,
    actor: User,
    incident: Incident,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="incident",
        resource_id=str(incident.id),
        user_id=actor.id,
        ip_address=ip_address,
        details=details,
    )


def _validate_assignee(session: Session, user_id: uuid.UUID) -> User:
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise BusinessRuleError("The assigned user must be an existing active user.")
    role_names = {role.name for role in user.roles}
    if not role_names.intersection(ASSIGNABLE_ROLES):
        raise BusinessRuleError(
            "Incidents can only be assigned to an Analyst, Operator, or Administrator."
        )
    return user


def _resolve_alerts(session: Session, alert_ids: list[str]) -> list[Alert]:
    ordered: list[str] = []
    seen: set[str] = set()
    for raw in alert_ids:
        value = str(raw).strip()
        if not value or len(value) > 160:
            raise BusinessRuleError("Alert identifiers must be 1-160 characters.")
        if value not in seen:
            seen.add(value)
            ordered.append(value)

    resolved: list[Alert] = []
    missing = 0
    for value in ordered:
        alert: Alert | None = None
        try:
            alert = session.get(Alert, uuid.UUID(value))
        except (ValueError, AttributeError, TypeError):
            alert = None
        if alert is None:
            alert = session.scalar(select(Alert).where(Alert.wazuh_alert_id == value))
        if alert is None:
            missing += 1
        else:
            resolved.append(alert)
    if missing:
        raise BusinessRuleError("One or more alerts were not found.")
    return resolved


def _recompute_seen(incident: Incident) -> None:
    if incident.alerts:
        stamps = [a.alert_timestamp for a in incident.alerts]
        incident.first_seen = min(stamps)
        incident.last_seen = max(stamps)


def _optional_text(value: str | None, *, lower: bool = False) -> str | None:
    if value is None:
        return None
    text_value = value.strip()
    if lower:
        text_value = text_value.lower()
    return text_value or None


def _ip_text(value: Any) -> str | None:
    return str(value) if value is not None else None


def _assignee(user: User | None) -> IncidentAssignee | None:
    if user is None:
        return None
    return IncidentAssignee(
        id=user.id,
        username=user.username,
        email=user.email,
        roles=sorted(role.name for role in user.roles),
    )


def to_summary(incident: Incident, alert_count: int | None = None) -> IncidentSummary:
    return IncidentSummary(
        id=incident.id,
        incident_number=incident.incident_number,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        incident_type=incident.incident_type,
        source_ip=_ip_text(incident.source_ip),
        destination_ip=_ip_text(incident.destination_ip),
        protocol=incident.protocol,
        detection_source=incident.detection_source,
        assigned_user_id=incident.assigned_user_id,
        assigned_user=_assignee(incident.assigned_user),
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        resolved_at=incident.resolved_at,
        closed_at=incident.closed_at,
        resolution_summary=incident.resolution_summary,
        created_by_id=incident.created_by_id,
        updated_by_id=incident.updated_by_id,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        alert_count=len(incident.alerts) if alert_count is None else alert_count,
        progress_pct=PROGRESS_BY_STATUS.get(incident.status, 0),
    )


def get_incident_or_404(session: Session, incident_id: uuid.UUID) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident not found.")
    return incident


def create_incident(
    session: Session,
    *,
    actor: User,
    payload: Any,
    ip_address: str | None,
) -> IncidentSummary:
    title = (payload.title or "").strip()
    if not title:
        raise BusinessRuleError("The incident title must not be empty.")

    alerts = _resolve_alerts(session, list(payload.alert_ids or []))

    assignee: User | None = None
    if payload.assigned_user_id is not None:
        granted = permissions_for_roles(role.name for role in actor.roles)
        if Permission.INCIDENTS_ASSIGN not in granted:
            raise PermissionDeniedError()
        assignee = _validate_assignee(session, payload.assigned_user_id)

    now = datetime.now(UTC)
    if alerts:
        first_seen = min(a.alert_timestamp for a in alerts)
        last_seen = max(a.alert_timestamp for a in alerts)
    else:
        first_seen = last_seen = now

    severity = (
        payload.severity.value
        if payload.severity is not None
        else (_derived_severity(alerts) or IncidentSeverity.MEDIUM.value)
    )

    incident = Incident(
        title=title[:255],
        description=_optional_text(payload.description),
        severity=severity,
        status=IncidentStatus.NEW.value,
        source_ip=_ip_text(payload.source_ip),
        destination_ip=_ip_text(payload.destination_ip),
        protocol=_optional_text(payload.protocol, lower=True),
        incident_type=(_optional_text(payload.incident_type, lower=True) or "unknown")[:64],
        detection_source=_optional_text(payload.detection_source),
        assigned_user_id=assignee.id if assignee else None,
        first_seen=first_seen,
        last_seen=last_seen,
        created_by_id=actor.id,
        updated_by_id=actor.id,
    )
    incident.incident_number = _next_incident_number(session)
    if alerts:
        incident.alerts = list(alerts)
    session.add(incident)
    session.flush()

    _audit(
        session,
        action="incident.created",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={
            "incident_number": incident.incident_number,
            "severity": incident.severity,
            "status": incident.status,
            "alert_count": len(alerts),
            "assigned_user_id": str(incident.assigned_user_id) if incident.assigned_user_id else None,
        },
    )
    session.flush()
    # Phase 13: best-effort notifications (savepoint-isolated; see service).
    notification_service.notify_incident_created(session, incident, actor)
    if incident.assigned_user_id is not None:
        notification_service.notify_incident_assigned(session, incident, actor)
    return to_summary(incident, alert_count=len(alerts))


def _validate_filters(filters: IncidentFilters) -> tuple[str | None, str | None]:
    for label, value in (("start_time", filters.start_time), ("end_time", filters.end_time)):
        if value is not None and value.tzinfo is None:
            raise BusinessRuleError(f"The '{label}' filter must include a timezone.")
    if (
        filters.start_time is not None
        and filters.end_time is not None
        and filters.start_time >= filters.end_time
    ):
        raise BusinessRuleError("The 'start_time' filter must precede 'end_time'.")
    source_ip = validate_ip(filters.source_ip) if filters.source_ip else None
    if filters.source_ip and source_ip is None:
        raise BusinessRuleError("The 'source_ip' filter is not a valid IP address.")
    destination_ip = validate_ip(filters.destination_ip) if filters.destination_ip else None
    if filters.destination_ip and destination_ip is None:
        raise BusinessRuleError("The 'destination_ip' filter is not a valid IP address.")
    return source_ip, destination_ip


def _conditions(filters: IncidentFilters, source_ip: str | None, destination_ip: str | None = None) -> list[ColumnExpressionArgument[bool]]:
    conditions: list[ColumnExpressionArgument[bool]] = []
    if filters.search:
        term = (
            filters.search.strip()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{term}%"
        conditions.append(
            Incident.title.ilike(pattern, escape="\\") | Incident.description.ilike(pattern, escape="\\")
        )
    if filters.severity:
        conditions.append(Incident.severity == filters.severity)
    if filters.status:
        conditions.append(Incident.status == filters.status)
    if filters.incident_type:
        conditions.append(Incident.incident_type == filters.incident_type.strip().lower())
    if source_ip is not None:
        conditions.append(Incident.source_ip == source_ip)
    if destination_ip is not None:
        conditions.append(Incident.destination_ip == destination_ip)
    if filters.assigned_user_id is not None:
        conditions.append(Incident.assigned_user_id == filters.assigned_user_id)
    if filters.start_time is not None:
        conditions.append(Incident.created_at >= filters.start_time)
    if filters.end_time is not None:
        conditions.append(Incident.created_at <= filters.end_time)
    return conditions


def _sort_column(sort_by: str) -> Any:
    return {
        "created_at": Incident.created_at,
        "updated_at": Incident.updated_at,
        "first_seen": Incident.first_seen,
        "last_seen": Incident.last_seen,
        "title": Incident.title,
        "severity": Incident.severity,
        "status": Incident.status,
    }[sort_by]


def list_incidents(session: Session, filters: IncidentFilters) -> IncidentListResponse:
    source_ip, destination_ip = _validate_filters(filters)
    conditions = _conditions(filters, source_ip, destination_ip)
    total = session.scalar(select(func.count()).select_from(Incident).where(*conditions)) or 0

    sort_column = _sort_column(filters.sort_by)
    ordering = sort_column.asc() if filters.sort_order == "asc" else sort_column.desc()
    offset = (filters.page - 1) * filters.page_size
    rows = session.execute(
        select(Incident, func.count(incident_alerts.c.alert_id).label("alert_count"))
        .select_from(Incident)
        .outerjoin(incident_alerts, incident_alerts.c.incident_id == Incident.id)
        .where(*conditions)
        .group_by(Incident.id)
        .order_by(ordering, Incident.created_at.desc())
        .offset(offset)
        .limit(filters.page_size)
    ).all()

    return IncidentListResponse(
        items=[to_summary(row[0], alert_count=int(row[1])) for row in rows],
        total=int(total),
        page=filters.page,
        page_size=filters.page_size,
        pages=math.ceil(int(total) / filters.page_size) if total else 0,
    )


def update_incident(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    payload: IncidentUpdateRequest,
    ip_address: str | None,
) -> IncidentSummary:
    supplied = payload.model_fields_set
    changed: list[str] = []
    severity_from = incident.severity

    if "title" in supplied:
        if payload.title is None or not payload.title.strip():
            raise BusinessRuleError("The incident title must not be empty.")
        incident.title = payload.title.strip()[:255]
        changed.append("title")
    if "description" in supplied:
        incident.description = _optional_text(payload.description)
        changed.append("description")
    if "severity" in supplied:
        if payload.severity is None:
            raise BusinessRuleError("Severity cannot be null.")
        incident.severity = payload.severity.value
        changed.append("severity")
    if "incident_type" in supplied:
        if payload.incident_type is None or not payload.incident_type.strip():
            raise BusinessRuleError("Incident type must not be empty.")
        incident.incident_type = payload.incident_type.strip().lower()[:64]
        changed.append("incident_type")
    if "source_ip" in supplied:
        incident.source_ip = _ip_text(payload.source_ip)
        changed.append("source_ip")
    if "destination_ip" in supplied:
        incident.destination_ip = _ip_text(payload.destination_ip)
        changed.append("destination_ip")
    if "protocol" in supplied:
        incident.protocol = _optional_text(payload.protocol, lower=True)
        changed.append("protocol")
    if "detection_source" in supplied:
        incident.detection_source = _optional_text(payload.detection_source)
        changed.append("detection_source")
    if "resolution_summary" in supplied:
        incident.resolution_summary = _optional_text(payload.resolution_summary)
        changed.append("resolution_summary")

    if changed:
        incident.updated_by_id = actor.id
    session.flush()

    if changed:
        details: dict[str, Any] = {"changed_fields": sorted(changed)}
        if "severity" in changed and incident.severity != severity_from:
            details["severity_from"] = severity_from
            details["severity_to"] = incident.severity
        _audit(
            session,
            action="incident.updated",
            actor=actor,
            incident=incident,
            ip_address=ip_address,
            details=details,
        )
        session.flush()
        if "severity" in changed and incident.severity != severity_from:
            notification_service.notify_incident_severity_increased(
                session, incident, actor, from_severity=severity_from
            )
    return to_summary(incident)


def allowed_statuses_for(incident: Incident, actor_role_names: set[str]) -> list[str]:
    allowed = set(ALLOWED_TRANSITIONS.get(incident.status, frozenset()))
    if incident.status in {IncidentStatus.CLOSED.value, IncidentStatus.FALSE_POSITIVE.value} and "administrator" not in actor_role_names:
        allowed.discard(IncidentStatus.INVESTIGATING.value)
    return sorted(allowed)


def change_status(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    target_status: str,
    resolution_summary: str | None,
    ip_address: str | None,
) -> IncidentSummary:
    current = incident.status
    role_names = {role.name for role in actor.roles}

    if target_status not in ALLOWED_TRANSITIONS.get(current, frozenset()):
        raise BusinessRuleError(
            f"Incident cannot move from '{current}' to '{target_status}'."
        )
    if (
        current in {IncidentStatus.CLOSED.value, IncidentStatus.FALSE_POSITIVE.value}
        and target_status == IncidentStatus.INVESTIGATING.value
        and "administrator" not in role_names
    ):
        raise PermissionDeniedError()

    now = datetime.now(UTC)
    provided_summary = _optional_text(resolution_summary)
    if target_status == IncidentStatus.FALSE_POSITIVE.value:
        effective_summary = provided_summary or _optional_text(incident.resolution_summary)
        if not effective_summary:
            raise BusinessRuleError("An explanation is required to mark an incident false positive.")
        incident.resolution_summary = effective_summary
        incident.resolved_at = None
        incident.closed_at = None
    elif target_status == IncidentStatus.RESOLVED.value:
        effective_summary = provided_summary or _optional_text(incident.resolution_summary)
        if not effective_summary:
            raise BusinessRuleError("A resolution summary is required to resolve an incident.")
        incident.resolution_summary = effective_summary
        incident.resolved_at = now
        incident.closed_at = None
    elif target_status == IncidentStatus.CLOSED.value:
        incident.closed_at = now
        if provided_summary:
            incident.resolution_summary = provided_summary
    elif target_status == IncidentStatus.INVESTIGATING.value and current in {
        IncidentStatus.RESOLVED.value,
        IncidentStatus.CLOSED.value,
        IncidentStatus.FALSE_POSITIVE.value,
    }:
        # Reopen: clear resolution/closure timestamps; summary kept as history.
        incident.resolved_at = None
        incident.closed_at = None

    incident.status = target_status
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.status_changed",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={
            "from_status": current,
            "to_status": target_status,
            "resolution_summary_provided": provided_summary is not None,
        },
    )
    session.flush()
    notification_service.notify_incident_status(
        session, incident, actor, from_status=current, to_status=target_status
    )
    return to_summary(incident)


def assign_incident(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    assigned_user_id: uuid.UUID | None,
    ip_address: str | None,
) -> IncidentSummary:
    previous = incident.assigned_user_id
    if assigned_user_id is not None:
        _validate_assignee(session, assigned_user_id)
    if previous == assigned_user_id:
        return to_summary(incident)

    incident.assigned_user_id = assigned_user_id
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.unassigned" if assigned_user_id is None else "incident.assigned",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={
            "from_user_id": str(previous) if previous else None,
            "to_user_id": str(assigned_user_id) if assigned_user_id else None,
        },
    )
    session.flush()
    if assigned_user_id is not None:
        notification_service.notify_incident_assigned(session, incident, actor)
    return to_summary(incident)


def associate_alerts(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    alert_ids: list[str],
    ip_address: str | None,
) -> tuple[IncidentSummary, int, int]:
    candidates = _resolve_alerts(session, alert_ids)
    existing_ids = {alert.id for alert in incident.alerts}
    new_alerts = [a for a in candidates if a.id not in existing_ids]
    duplicate_count = len(candidates) - len(new_alerts)

    for alert in new_alerts:
        incident.alerts.append(alert)
    if new_alerts:
        _recompute_seen(incident)
        incident.updated_by_id = actor.id
    session.flush()

    if new_alerts:
        _audit(
            session,
            action="incident.alerts_associated",
            actor=actor,
            incident=incident,
            ip_address=ip_address,
            details={
                "associated_count": len(new_alerts),
                "duplicate_count": duplicate_count,
                "alert_ids": [str(a.id) for a in new_alerts],
            },
        )
        session.flush()
    return to_summary(incident), len(new_alerts), duplicate_count


def remove_alert_association(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    alert_ref: str,
    ip_address: str | None,
) -> IncidentSummary:
    alerts = _resolve_alerts(session, [alert_ref])
    alert = alerts[0]
    if alert not in incident.alerts:
        raise NotFoundError("Alert association not found.")

    incident.alerts.remove(alert)
    _recompute_seen(incident)
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.alert_removed",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={"alert_id": str(alert.id)},
    )
    session.flush()
    return to_summary(incident)


def _note_read(note: IncidentNote, author_username: str | None = None) -> IncidentNoteRead:
    username = author_username
    if username is None and note.author is not None:
        username = note.author.username
    return IncidentNoteRead(
        id=note.id,
        incident_id=note.incident_id,
        author_user_id=note.author_user_id,
        author_username=username,
        kind=note.kind or "note",
        content=note.content,
        created_at=note.created_at,
        updated_at=note.updated_at,
    )


def create_note(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    content: str,
    ip_address: str | None,
    kind: str = "note",
) -> IncidentNoteRead:
    cleaned = (content or "").strip()
    if not cleaned:
        raise BusinessRuleError("Note content must not be empty.")
    if len(cleaned) > 5000:
        raise BusinessRuleError("Note content must not exceed 5000 characters.")

    if kind not in {"note", "finding", "false_positive"}:
        raise BusinessRuleError("Invalid note kind.")
    note = IncidentNote(
        incident_id=incident.id,
        author_user_id=actor.id,
        content=cleaned,
        kind=kind,
    )
    session.add(note)
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.note_added",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        # Content is intentionally not copied into the audit/timeline record.
        details={"note_id": str(note.id)},
    )
    session.flush()
    return _note_read(note, author_username=actor.username)


def list_notes(session: Session, incident: Incident) -> list[IncidentNoteRead]:
    notes = sorted(incident.notes, key=lambda n: n.created_at)
    return [_note_read(note) for note in notes]


def edit_note(
    session: Session,
    incident: Incident,
    note_id: uuid.UUID,
    *,
    actor: User,
    content: str,
    kind: str | None,
    ip_address: str | None,
) -> IncidentNoteRead:
    """Edit a note: author only, or any administrator (audited)."""

    note = session.get(IncidentNote, note_id)
    if note is None or note.incident_id != incident.id:
        raise NotFoundError("Investigation note not found.")
    role_names = {role.name for role in actor.roles}
    if note.author_user_id != actor.id and "administrator" not in role_names:
        raise PermissionDeniedError()
    cleaned = (content or "").strip()
    if not cleaned:
        raise BusinessRuleError("Note content must not be empty.")
    if len(cleaned) > 5000:
        raise BusinessRuleError("Note content must not exceed 5000 characters.")
    if kind is not None and kind not in {"note", "finding", "false_positive"}:
        raise BusinessRuleError("Invalid note kind.")
    note.content = cleaned
    if kind is not None:
        note.kind = kind
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.note_edited",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={"note_id": str(note.id)},
    )
    session.flush()
    return _note_read(note, author_username=actor.username)


import re as _re
from urllib.parse import urlsplit as _urlsplit

_EVIDENCE_KINDS = {
    "alert_ref", "ip", "domain", "url", "hash",
    "log_ref", "suricata_ref", "nginx_ref", "other",
}
_DOMAIN_RE = _re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_HASH_RE = _re.compile(r"^[a-f0-9]+$")


def _validate_evidence_reference(session: Session, kind: str, reference: str) -> str:
    if kind not in _EVIDENCE_KINDS:
        raise BusinessRuleError("Invalid evidence kind.")
    text = (reference or "").strip()
    if not text or len(text) > 512:
        raise BusinessRuleError("Evidence reference must be 1-512 characters.")
    if any(ord(ch) < 32 for ch in text):
        raise BusinessRuleError("Evidence reference contains control characters.")
    if kind == "alert_ref":
        alerts = _resolve_alerts(session, [text])
        return str(alerts[0].id)
    if kind == "ip":
        canonical = validate_ip(text)
        if canonical is None:
            raise BusinessRuleError("Evidence IP is not a valid IPv4 or IPv6 address.")
        return canonical
    if kind == "domain":
        lowered = text.lower().rstrip(".")
        if not _DOMAIN_RE.fullmatch(lowered):
            raise BusinessRuleError("Evidence domain is not a valid domain name.")
        return lowered
    if kind == "url":
        parts = _urlsplit(text)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise BusinessRuleError("Evidence URL must be an http(s) URL with a host.")
        if parts.username or parts.password:
            raise BusinessRuleError("Evidence URLs must not contain credentials.")
        rebuilt = f"{parts.scheme}://{parts.netloc}{parts.path}"
        if parts.query:
            rebuilt += f"?{parts.query}"
        return rebuilt[:512]
    if kind == "hash":
        lowered = text.lower()
        if not _HASH_RE.fullmatch(lowered) or len(lowered) not in {32, 40, 64, 128}:
            raise BusinessRuleError("Evidence hash must be a 32/40/64/128-char hex digest.")
        return lowered
    return text


def _evidence_read(item: IncidentEvidence) -> Any:
    from app.schemas.incident import IncidentEvidenceRead

    return IncidentEvidenceRead(
        id=item.id,
        incident_id=item.incident_id,
        kind=item.kind,
        reference=item.reference,
        description=item.description,
        created_by_id=item.created_by_id,
        created_by_username=item.created_by_user.username if item.created_by_user else None,
        created_at=item.created_at,
    )


def create_evidence(
    session: Session,
    incident: Incident,
    *,
    actor: User,
    kind: str,
    reference: str,
    description: str | None,
    ip_address: str | None,
) -> Any:
    canonical = _validate_evidence_reference(session, kind, reference)
    duplicate = session.scalar(
        select(IncidentEvidence.id).where(
            IncidentEvidence.incident_id == incident.id,
            IncidentEvidence.kind == kind,
            IncidentEvidence.reference == canonical,
        )
    )
    if duplicate is not None:
        raise ConflictError("This evidence reference is already attached to the incident.")
    item = IncidentEvidence(
        incident_id=incident.id,
        kind=kind,
        reference=canonical,
        description=_optional_text(description),
        created_by_id=actor.id,
    )
    session.add(item)
    incident.updated_by_id = actor.id
    session.flush()
    _audit(
        session,
        action="incident.evidence_added",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={"evidence_id": str(item.id), "kind": kind, "reference": canonical},
    )
    session.flush()
    return _evidence_read(item)


def list_evidence(session: Session, incident: Incident) -> list[Any]:
    items = sorted(incident.evidence_items, key=lambda e: e.created_at)
    return [_evidence_read(item) for item in items]


def delete_evidence(
    session: Session,
    incident: Incident,
    evidence_id: uuid.UUID,
    *,
    actor: User,
    ip_address: str | None,
) -> None:
    item = session.get(IncidentEvidence, evidence_id)
    if item is None or item.incident_id != incident.id:
        raise NotFoundError("Evidence not found.")
    _audit(
        session,
        action="incident.evidence_removed",
        actor=actor,
        incident=incident,
        ip_address=ip_address,
        details={"evidence_id": str(item.id), "kind": item.kind, "reference": item.reference},
    )
    incident.updated_by_id = actor.id
    session.delete(item)
    session.flush()


def _timeline_rows(
    session: Session, incident: Incident, *, page: int | None, page_size: int | None
) -> tuple[list[TimelineEvent], int]:
    """Merged chronological timeline: audit events + alert detections +
    linked response actions, all from real stored records."""

    audit_rows = session.scalars(
        select(AuditLog)
        .where(
            AuditLog.resource_type == "incident",
            AuditLog.resource_id == str(incident.id),
        )
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
    ).all()
    response_rows = session.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.created_at.asc())
    ).all()

    user_ids = {row.user_id for row in audit_rows if row.user_id is not None}
    for row in response_rows:
        if row.requested_by:
            user_ids.add(row.requested_by)
        if row.approved_by_id:
            user_ids.add(row.approved_by_id)
    usernames: dict[uuid.UUID, str] = {}
    if user_ids:
        usernames = {
            user.id: user.username
            for user in session.scalars(select(User).where(User.id.in_(user_ids))).all()
        }

    events: list[TimelineEvent] = [
        TimelineEvent(
            id=row.id,
            action=row.action,
            actor_user_id=row.user_id,
            actor_username=usernames.get(row.user_id) if row.user_id else None,
            details=row.details if isinstance(row.details, dict) else None,
            created_at=row.created_at,
        )
        for row in audit_rows
    ]
    for alert in incident.alerts:
        events.append(
            TimelineEvent(
                id=alert.id,
                action="alert.detected",
                actor_user_id=None,
                actor_username=None,
                details={
                    "alert_id": str(alert.id),
                    "wazuh_alert_id": alert.wazuh_alert_id,
                    "rule_id": alert.rule_id,
                    "source_ip": str(alert.source_ip) if alert.source_ip else None,
                },
                created_at=alert.alert_timestamp,
            )
        )
    for row in response_rows:
        events.append(
            TimelineEvent(
                id=row.id,
                action=f"response.{row.decision_type or row.action_type}",
                actor_user_id=row.approved_by_id or row.requested_by,
                actor_username=(
                    usernames.get(row.approved_by_id or row.requested_by)  # type: ignore[arg-type]
                    if (row.approved_by_id or row.requested_by)
                    else None
                ),
                details={
                    "response_action_id": str(row.id),
                    "action_type": row.action_type,
                    "execution_status": row.execution_status,
                    "target_ip": str(row.target_ip) if row.target_ip else None,
                },
                created_at=row.executed_at or row.completed_at or row.created_at,
            )
        )

    events.sort(key=lambda e: (e.created_at, e.action, str(e.id)))
    total = len(events)
    if page is not None and page_size is not None:
        start_index = (page - 1) * page_size
        events = events[start_index : start_index + page_size]
    return events, int(total)


def get_timeline(
    session: Session, incident: Incident, *, page: int = 1, page_size: int = 50
) -> TimelineResponse:
    events, total = _timeline_rows(session, incident, page=page, page_size=page_size)
    return TimelineResponse(
        items=events,
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) if total else 0,
    )


def get_detail(session: Session, incident: Incident, actor_role_names: set[str]) -> IncidentDetail:
    summary = to_summary(incident)
    events, _ = _timeline_rows(session, incident, page=None, page_size=None)
    alerts: list[StoredAlertSummary] = [
        alert_to_summary(a)
        for a in sorted(incident.alerts, key=lambda a: a.alert_timestamp, reverse=True)
    ]
    return IncidentDetail(
        **summary.model_dump(),
        alerts=alerts,
        notes=list_notes(session, incident),
        evidence=list_evidence(session, incident),
        timeline=events,
        allowed_statuses=allowed_statuses_for(incident, actor_role_names),
    )


def get_statistics(
    session: Session,
    *,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> IncidentStatistics:
    for label, value in (("start_time", start_time), ("end_time", end_time)):
        if value is not None and value.tzinfo is None:
            raise BusinessRuleError(f"The '{label}' filter must include a timezone.")
    if start_time is not None and end_time is not None and start_time >= end_time:
        raise BusinessRuleError("The 'start_time' filter must precede 'end_time'.")

    total = session.scalar(select(func.count()).select_from(Incident)) or 0
    status_counts = dict(
        session.execute(select(Incident.status, func.count()).group_by(Incident.status)).all()
    )
    severity_counts = dict(
        session.execute(select(Incident.severity, func.count()).group_by(Incident.severity)).all()
    )
    unassigned = (
        session.scalar(
            select(func.count()).select_from(Incident).where(Incident.assigned_user_id.is_(None))
        )
        or 0
    )

    range_conditions: list[ColumnExpressionArgument[bool]] = []
    if start_time is not None:
        range_conditions.append(Incident.created_at >= start_time)
    if end_time is not None:
        range_conditions.append(Incident.created_at <= end_time)
    created_in_range = (
        session.scalar(select(func.count()).select_from(Incident).where(*range_conditions)) or 0
    )

    return IncidentStatistics(
        total=int(total),
        new=int(status_counts.get("new", 0)),
        open=int(status_counts.get("open", 0)),
        investigating=int(status_counts.get("investigating", 0)),
        resolved=int(status_counts.get("resolved", 0)),
        closed=int(status_counts.get("closed", 0)),
        contained=int(status_counts.get("contained", 0)),
        false_positive=int(status_counts.get("false_positive", 0)),
        critical=int(severity_counts.get("critical", 0)),
        high=int(severity_counts.get("high", 0)),
        medium=int(severity_counts.get("medium", 0)),
        low=int(severity_counts.get("low", 0)),
        informational=int(severity_counts.get("informational", 0)),
        unassigned=int(unassigned),
        created_in_range=int(created_in_range),
        range_start=start_time,
        range_end=end_time,
    )


def list_assignable_users(session: Session) -> list[AssignableUser]:
    users = (
        session.scalars(
            select(User)
            .join(User.roles)
            .where(User.is_active.is_(True), Role.name.in_(sorted(ASSIGNABLE_ROLES)))
            .distinct()
            .order_by(User.username.asc())
        )
        .unique()
        .all()
    )
    return [
        AssignableUser(
            id=user.id,
            username=user.username,
            email=user.email,
            roles=sorted(role.name for role in user.roles),
        )
        for user in users
    ]
