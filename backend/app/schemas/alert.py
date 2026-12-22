"""Alert request/response contracts.

Phase 5 contracts cover locally stored (PostgreSQL) alerts and ingestion runs.
Live Wazuh search contracts remain in :mod:`app.schemas.wazuh`.
"""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, IPvAnyAddress

from app.models.enums import AlertStatus
from app.schemas.base import InputModel, ORMModel
from app.schemas.wazuh import WazuhSyncRequest


class AlertCreate(InputModel):
    wazuh_alert_id: str | None = Field(default=None, max_length=128)
    rule_id: str = Field(min_length=1, max_length=64)
    rule_level: int = Field(ge=0, le=15)
    rule_description: str = Field(min_length=1)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    agent_name: str | None = Field(default=None, max_length=128)
    manager_name: str | None = Field(default=None, max_length=128)
    decoder_name: str | None = Field(default=None, max_length=64)
    alert_timestamp: AwareDatetime
    raw_alert: dict[str, Any] = Field(default_factory=dict)
    source_type: str | None = Field(default=None, max_length=32)
    alert_category: str | None = Field(default=None, max_length=128)
    rule_groups: list[str] | None = None
    http_method: str | None = Field(default=None, max_length=16)
    http_status_code: int | None = Field(default=None, ge=100, le=599)
    request_path: str | None = None
    status: AlertStatus = AlertStatus.NEW


class AlertRead(AlertCreate, ORMModel):
    id: UUID
    created_at: datetime


class StoredAlertSummary(ORMModel):
    """One locally stored alert (list view; the raw JSON is omitted)."""

    id: UUID
    wazuh_alert_id: str | None = None
    rule_id: str
    rule_level: int = Field(ge=0, le=15)
    severity: Literal["low", "medium", "high", "critical"]
    rule_description: str
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    agent_name: str | None = None
    manager_name: str | None = None
    decoder_name: str | None = None
    source_type: str | None = None
    alert_category: str | None = None
    rule_groups: list[str] = Field(default_factory=list)
    http_method: str | None = None
    http_status_code: int | None = None
    request_path: str | None = None
    event_type: str | None = None
    status: str
    alert_timestamp: datetime
    created_at: datetime


class StoredAlertDetail(StoredAlertSummary):
    """Full stored alert, including the preserved original Wazuh document."""

    raw_alert: dict[str, Any]


class AlertStatusUpdate(InputModel):
    """Lifecycle status change submitted from the dashboard alert detail."""

    status: Literal["new", "acknowledged", "triaged", "closed", "false_positive"]


class AlertListResponse(ORMModel):
    items: list[StoredAlertSummary]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)
    # Counts by severity bucket for the same filters, excluding the rule-level
    # range itself, so summary cards stay stable while filtering by severity.
    severity_counts: dict[str, int] = Field(default_factory=dict)


class IngestionRequest(WazuhSyncRequest):
    """Manual ingestion trigger. Reuses the Phase 4 window validation rules."""

    pass


class IngestionResult(ORMModel):
    """Safe result of one ingestion run (no credentials or upstream bodies)."""

    status: Literal["completed", "failed"]
    trigger: str
    fetched: int = Field(ge=0)
    processed: int = Field(ge=0)
    inserted: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    invalid: int = Field(ge=0)
    failed: int = Field(ge=0)
    pages: int = Field(ge=0)
    window_start: datetime
    window_end: datetime
    duration_ms: float = Field(ge=0)
    started_at: datetime
    completed_at: datetime | None = None
    error_summary: str | None = None


class IngestionStatusResponse(ORMModel):
    """Latest persisted ingestion state for dashboards and operators."""

    running: bool = False
    status: str | None = None
    trigger: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    last_successful_sync_at: datetime | None = None
    fetched: int | None = None
    processed: int | None = None
    inserted: int | None = None
    duplicates: int | None = None
    invalid: int | None = None
    failed: int | None = None
    pages: int | None = None
    window_start: datetime | None = None
    window_end: datetime | None = None
    error_summary: str | None = None
