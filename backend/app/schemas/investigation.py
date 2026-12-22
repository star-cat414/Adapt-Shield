"""Phase 11 investigation + threat-intelligence contracts."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.schemas.alert import StoredAlertSummary
from app.schemas.base import InputModel, ORMModel
from app.schemas.incident import IncidentSummary
from app.schemas.response import ResponseActionRead
from app.services.alert_ingestion.validator import validate_ip


class IPInvestigationRead(ORMModel):
    ip: str
    classification: str
    is_protected: bool = False
    protection_reason: str | None = None
    alert_count: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    categories: list[dict] = Field(default_factory=list)
    recent_alerts: list[StoredAlertSummary] = Field(default_factory=list)
    related_incidents: list[IncidentSummary] = Field(default_factory=list)
    response_actions: list[ResponseActionRead] = Field(default_factory=list)
    firewall_blocked: bool = False
    firewall_block_expires_at: datetime | None = None
    checked_at: datetime


class ThreatIndicatorCreateRequest(InputModel):
    kind: Literal["ip", "domain", "url", "hash"]
    value: str = Field(min_length=1, max_length=512)
    category: str = Field(default="other", max_length=64)
    confidence: Literal["low", "medium", "high"] = "medium"
    source: str = Field(default="manual", max_length=128)
    comment: str | None = Field(default=None, max_length=2000)

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("Indicator value must not be empty.")
        return text

    @model_validator(mode="after")
    def validate_kind_value(self) -> "ThreatIndicatorCreateRequest":
        # Format validation is shared with the service layer so API and
        # telemetry-sync creation follow exactly the same rules. Imported
        # lazily to avoid a schema/service import cycle.
        from app.services.investigation_service import normalize_indicator_value

        self.value = normalize_indicator_value(self.kind, self.value)
        return self


class ThreatIndicatorUpdateRequest(InputModel):
    category: str | None = Field(default=None, max_length=64)
    confidence: Literal["low", "medium", "high"] | None = None
    source: str | None = Field(default=None, max_length=128)
    comment: str | None = Field(default=None, max_length=2000)


class ThreatIndicatorRead(ORMModel):
    id: UUID
    kind: str
    value: str
    category: str
    confidence: str
    source: str
    comment: str | None = None
    first_seen: datetime
    last_seen: datetime
    created_by_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class ThreatIndicatorListResponse(ORMModel):
    items: list[ThreatIndicatorRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class ThreatSyncResult(ORMModel):
    created: int = Field(ge=0)
    updated: int = Field(ge=0)
    skipped: int = Field(ge=0)
