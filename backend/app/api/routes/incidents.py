"""Phase 6 incident-management API routes.

Thin handlers: RBAC dependencies, request parsing and commits live here;
lifecycle rules, transitions, association and statistics logic live in
:mod:`app.services.incident_service`. Every mutation records an audit event
(incident timeline) with safe metadata.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.api.dependencies.permissions import require_permissions
from app.core.exceptions import PermissionDeniedError
from app.core.permissions import Permission, permissions_for_roles
from app.db.session import get_db
from app.models.enums import IncidentSeverity, IncidentStatus
from app.models.user import User
from app.schemas.incident import (
    AssignableUser,
    AssociateAlertsRequest,
    IncidentAssignRequest,
    IncidentCreateRequest,
    IncidentEvidenceCreateRequest,
    IncidentEvidenceRead,
    IncidentDetail,
    IncidentListResponse,
    IncidentNoteCreateRequest,
    IncidentNoteRead,
    IncidentNoteUpdateRequest,
    IncidentStatistics,
    IncidentStatusRequest,
    IncidentSummary,
    IncidentUpdateRequest,
    TimelineResponse,
)
from app.services import incident_service
from app.services.audit_service import record_audit_safely, safe_client_ip

router = APIRouter(prefix="/incidents", tags=["incidents"])


def _commit_detail(session: Session, incident_id: uuid.UUID, actor: User) -> IncidentDetail:
    incident = incident_service.get_incident_or_404(session, incident_id)
    detail = incident_service.get_detail(session, incident, {role.name for role in actor.roles})
    session.commit()
    return detail


def _require_note_permission(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Notes: incidents:update holders, plus Operators (operational notes)."""

    granted = permissions_for_roles(role.name for role in user.roles)
    role_names = {role.name for role in user.roles}
    if Permission.INCIDENTS_UPDATE in granted or "operator" in role_names:
        return user
    record_audit_safely(
        db,
        action="authz.denied",
        resource_type="endpoint",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={
            "required_permissions": ["incidents:update"],
            "method": request.method,
            "path": request.url.path,
        },
    )
    raise PermissionDeniedError()


@router.get("", response_model=IncidentListResponse, summary="List incidents")
def list_incidents(
    search: str | None = Query(default=None, max_length=128),
    severity: IncidentSeverity | None = Query(default=None),
    status: IncidentStatus | None = Query(default=None),
    incident_type: str | None = Query(default=None, max_length=64),
    source_ip: str | None = Query(default=None, max_length=64),
    assigned_user_id: uuid.UUID | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    sort_by: Literal["created_at", "updated_at", "first_seen", "last_seen", "title", "severity", "status"] = Query(default="created_at"),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> IncidentListResponse:
    return incident_service.list_incidents(
        session,
        incident_service.IncidentFilters(
            search=search,
            severity=severity.value if severity else None,
            status=status.value if status else None,
            incident_type=incident_type,
            source_ip=source_ip,
            assigned_user_id=assigned_user_id,
            start_time=start_time,
            end_time=end_time,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_order=sort_order,
        ),
    )


@router.get("/statistics", response_model=IncidentStatistics, summary="Get incident statistics")
def incident_statistics(
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> IncidentStatistics:
    return incident_service.get_statistics(session, start_time=start_time, end_time=end_time)


@router.get("/assignable-users", response_model=list[AssignableUser], summary="List users incidents can be assigned to")
def assignable_users(
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_ASSIGN)),
) -> list[AssignableUser]:
    return incident_service.list_assignable_users(session)


@router.get("/{incident_id}", response_model=IncidentDetail, summary="Get incident detail")
def incident_detail(
    incident_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> IncidentDetail:
    incident = incident_service.get_incident_or_404(session, incident_id)
    return incident_service.get_detail(session, incident, {role.name for role in user.roles})


@router.post("", response_model=IncidentSummary, summary="Create an incident", status_code=201)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_CREATE)),
) -> IncidentSummary:
    summary = incident_service.create_incident(
        session, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return summary


@router.put("/{incident_id}", response_model=IncidentSummary, summary="Update incident details")
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentSummary:
    incident = incident_service.get_incident_or_404(session, incident_id)
    summary = incident_service.update_incident(
        session, incident, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return summary


@router.patch("/{incident_id}/status", response_model=IncidentSummary, summary="Change incident status")
def change_incident_status(
    incident_id: uuid.UUID,
    payload: IncidentStatusRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentSummary:
    incident = incident_service.get_incident_or_404(session, incident_id)
    summary = incident_service.change_status(
        session,
        incident,
        actor=user,
        target_status=payload.status.value,
        resolution_summary=payload.resolution_summary,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    return summary


@router.patch("/{incident_id}/assign", response_model=IncidentSummary, summary="Assign or unassign an incident")
def assign_incident(
    incident_id: uuid.UUID,
    payload: IncidentAssignRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_ASSIGN)),
) -> IncidentSummary:
    incident = incident_service.get_incident_or_404(session, incident_id)
    summary = incident_service.assign_incident(
        session,
        incident,
        actor=user,
        assigned_user_id=payload.assigned_user_id,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    return summary


@router.post("/{incident_id}/alerts", response_model=IncidentDetail, summary="Associate alerts with an incident")
def associate_alerts(
    incident_id: uuid.UUID,
    payload: AssociateAlertsRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentDetail:
    incident = incident_service.get_incident_or_404(session, incident_id)
    incident_service.associate_alerts(
        session,
        incident,
        actor=user,
        alert_ids=payload.alert_ids,
        ip_address=safe_client_ip(request),
    )
    return _commit_detail(session, incident_id, user)


@router.delete("/{incident_id}/alerts/{alert_id}", response_model=IncidentDetail, summary="Remove an alert association")
def remove_alert(
    request: Request,
    incident_id: uuid.UUID,
    alert_id: str = Path(min_length=1, max_length=160),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentDetail:
    incident = incident_service.get_incident_or_404(session, incident_id)
    incident_service.remove_alert_association(
        session,
        incident,
        actor=user,
        alert_ref=alert_id,
        ip_address=safe_client_ip(request),
    )
    return _commit_detail(session, incident_id, user)


@router.get("/{incident_id}/notes", response_model=list[IncidentNoteRead], summary="List investigation notes")
def list_notes(
    incident_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> list[IncidentNoteRead]:
    incident = incident_service.get_incident_or_404(session, incident_id)
    return incident_service.list_notes(session, incident)


@router.post("/{incident_id}/notes", response_model=IncidentNoteRead, summary="Add an investigation note", status_code=201)
def create_note(
    incident_id: uuid.UUID,
    payload: IncidentNoteCreateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(_require_note_permission),
) -> IncidentNoteRead:
    incident = incident_service.get_incident_or_404(session, incident_id)
    note = incident_service.create_note(
        session,
        incident,
        actor=user,
        content=payload.content,
        ip_address=safe_client_ip(request),
        kind=payload.kind,
    )
    session.commit()
    return note


@router.put("/{incident_id}/notes/{note_id}", response_model=IncidentNoteRead, summary="Edit an investigation note")
def edit_note(
    incident_id: uuid.UUID,
    note_id: uuid.UUID,
    payload: IncidentNoteUpdateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentNoteRead:
    incident = incident_service.get_incident_or_404(session, incident_id)
    note = incident_service.edit_note(
        session, incident, note_id, actor=user, content=payload.content,
        kind=payload.kind, ip_address=safe_client_ip(request),
    )
    session.commit()
    return note


@router.post("/{incident_id}/evidence", response_model=IncidentEvidenceRead, summary="Add evidence reference", status_code=201)
def create_evidence(
    incident_id: uuid.UUID,
    payload: IncidentEvidenceCreateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> IncidentEvidenceRead:
    incident = incident_service.get_incident_or_404(session, incident_id)
    item = incident_service.create_evidence(
        session, incident, actor=user, kind=payload.kind,
        reference=payload.reference, description=payload.description,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    return item


@router.get("/{incident_id}/evidence", response_model=list[IncidentEvidenceRead], summary="List incident evidence")
def list_evidence(
    incident_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> list[IncidentEvidenceRead]:
    incident = incident_service.get_incident_or_404(session, incident_id)
    return incident_service.list_evidence(session, incident)


@router.delete("/{incident_id}/evidence/{evidence_id}", summary="Remove an evidence reference")
def delete_evidence(
    request: Request,
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> dict[str, bool]:
    incident = incident_service.get_incident_or_404(session, incident_id)
    incident_service.delete_evidence(
        session, incident, evidence_id, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return {"deleted": True}


@router.get("/{incident_id}/timeline", response_model=TimelineResponse, summary="Get incident timeline")
def incident_timeline(
    incident_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> TimelineResponse:
    incident = incident_service.get_incident_or_404(session, incident_id)
    return incident_service.get_timeline(session, incident, page=page, page_size=page_size)
