"""Phase 6 incident-management request/response contracts.

Status is never accepted on create (new incidents start as ``new``) and is
changed only through the dedicated status endpoint, which enforces the
lifecycle transitions. Response models expose safe user summaries only —
never password hashes or other sensitive user fields.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field, IPvAnyAddress

from app.models.enums import IncidentSeverity, IncidentStatus
from app.schemas.alert import StoredAlertSummary
from app.schemas.base import InputModel, ORMModel


class IncidentCreateRequest(InputModel):
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    severity: IncidentSeverity | None = None
    incident_type: str = Field(default="unknown", min_length=1, max_length=64)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    protocol: str | None = Field(default=None, max_length=16)
    detection_source: str | None = Field(default=None, max_length=64)
    assigned_user_id: UUID | None = None
    alert_ids: list[str] = Field(default_factory=list, max_length=100)


class IncidentUpdateRequest(InputModel):
    """Partial update of permitted fields (status/assignment excluded)."""

    title: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    severity: IncidentSeverity | None = None
    incident_type: str | None = Field(default=None, min_length=1, max_length=64)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    protocol: str | None = Field(default=None, max_length=16)
    detection_source: str | None = Field(default=None, max_length=64)
    resolution_summary: str | None = Field(default=None, max_length=5000)


class IncidentStatusRequest(InputModel):
    status: IncidentStatus
    resolution_summary: str | None = Field(default=None, max_length=5000)


class IncidentAssignRequest(InputModel):
    assigned_user_id: UUID | None = None


class AssociateAlertsRequest(InputModel):
    alert_ids: list[str] = Field(min_length=1, max_length=100)


class IncidentNoteCreateRequest(InputModel):
    content: str = Field(min_length=1, max_length=5000)
    kind: str = Field(default="note", pattern="^(note|finding|false_positive)$")
    kind: str = Field(default="note", pattern="^(note|finding|false_positive)$")


class IncidentNoteUpdateRequest(InputModel):
    content: str = Field(min_length=1, max_length=5000)
    kind: str | None = Field(default=None, pattern="^(note|finding|false_positive)$")


class IncidentEvidenceCreateRequest(InputModel):
    kind: str = Field(pattern="^(alert_ref|ip|domain|url|hash|log_ref|suricata_ref|nginx_ref|other)$")
    reference: str = Field(min_length=1, max_length=512)
    description: str | None = Field(default=None, max_length=1000)


class IncidentEvidenceRead(ORMModel):
    id: UUID
    incident_id: UUID
    kind: str
    reference: str
    description: str | None = None
    created_by_id: UUID | None = None
    created_by_username: str | None = None
    created_at: datetime


class IncidentAssignee(ORMModel):
    id: UUID
    username: str
    email: str
    roles: list[str] = Field(default_factory=list)


class IncidentSummary(ORMModel):
    id: UUID
    incident_number: str | None = None
    title: str
    description: str | None = None
    severity: str
    status: str
    incident_type: str
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str | None = None
    detection_source: str | None = None
    assigned_user_id: UUID | None = None
    assigned_user: IncidentAssignee | None = None
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    resolution_summary: str | None = None
    created_by_id: UUID | None = None
    updated_by_id: UUID | None = None
    created_at: datetime
    updated_at: datetime
    alert_count: int = Field(default=0, ge=0)
    progress_pct: int = Field(default=0, ge=0, le=100)


class IncidentNoteRead(ORMModel):
    id: UUID
    incident_id: UUID
    author_user_id: UUID | None = None
    author_username: str | None = None
    kind: str = "note"
    content: str
    created_at: datetime
    updated_at: datetime


class TimelineEvent(ORMModel):
    id: UUID
    action: str
    actor_user_id: UUID | None = None
    actor_username: str | None = None
    details: dict[str, Any] | None = None
    created_at: datetime


class IncidentDetail(IncidentSummary):
    alerts: list[StoredAlertSummary] = Field(default_factory=list)
    notes: list[IncidentNoteRead] = Field(default_factory=list)
    evidence: list[IncidentEvidenceRead] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    allowed_statuses: list[str] = Field(default_factory=list)


class IncidentListResponse(ORMModel):
    items: list[IncidentSummary]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class TimelineResponse(ORMModel):
    items: list[TimelineEvent]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class IncidentStatistics(ORMModel):
    total: int = Field(ge=0)
    new: int = Field(ge=0)
    open: int = Field(ge=0)
    investigating: int = Field(ge=0)
    resolved: int = Field(ge=0)
    closed: int = Field(ge=0)
    contained: int = Field(default=0, ge=0)
    false_positive: int = Field(default=0, ge=0)
    critical: int = Field(ge=0)
    high: int = Field(ge=0)
    medium: int = Field(ge=0)
    low: int = Field(ge=0)
    informational: int = Field(default=0, ge=0)
    unassigned: int = Field(ge=0)
    created_in_range: int = Field(ge=0)
    range_start: datetime | None = None
    range_end: datetime | None = None


class AssignableUser(ORMModel):
    id: UUID
    username: str
    email: str
    roles: list[str] = Field(default_factory=list)


# Backwards-compatible aliases for the Phase 2 contract names.
IncidentCreate = IncidentCreateRequest
IncidentRead = IncidentSummary
