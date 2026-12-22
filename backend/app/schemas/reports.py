"""Phase 12 SOC reports & security analytics contracts."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from app.schemas.base import InputModel, ORMModel
from app.schemas.dashboard import (
    DashboardCategoryCount,
    DashboardResponseBucket,
    DashboardTimeBucket,
)

ReportType = Literal[
    "overview", "alerts", "incidents", "responses", "firewall", "threat-intel", "audit"
]


class ReportsOverviewRead(ORMModel):
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    range_hours: int
    severity_filter: str | None = None
    category_filter: str | None = None
    alerts_total: int = Field(ge=0)
    alerts_previous_total: int = Field(ge=0)
    alerts_trend_pct: float | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    timeseries: list[DashboardTimeBucket] = Field(default_factory=list)
    categories: list[DashboardCategoryCount] = Field(default_factory=list)
    incidents_total: int = Field(ge=0)
    incidents_active: int = Field(ge=0)
    incidents_resolved: int = Field(ge=0)
    incidents_false_positive: int = Field(ge=0)
    incident_status_counts: dict[str, int] = Field(default_factory=dict)
    incident_trends: list[dict] = Field(default_factory=list)
    responses_total: int = Field(ge=0)
    responses_succeeded: int = Field(ge=0)
    responses_failed: int = Field(ge=0)
    responses_simulated: int = Field(ge=0)
    responses_pending: int = Field(ge=0)
    pending_approvals: int = Field(ge=0)
    response_activity: list[DashboardResponseBucket] = Field(default_factory=list)
    firewall_blocks_created: int = Field(ge=0)
    firewall_unblocks: int = Field(ge=0)
    firewall_expired: int = Field(ge=0)
    firewall_failed: int = Field(ge=0)
    blocked_ips_active: int = Field(ge=0)


class ReportExportRequest(InputModel):
    report_type: ReportType
    start_time: AwareDatetime | None = None
    end_time: AwareDatetime | None = None
    range_hours: int | None = Field(default=None, ge=1, le=2160)
    severity: Literal["critical", "high", "medium", "low", "informational"] | None = None
    category: str | None = Field(default=None, max_length=64)


class ReportHistoryRead(ORMModel):
    id: UUID
    report_name: str
    report_type: str
    export_format: str
    generated_by_id: UUID | None = None
    generated_by_username: str | None = None
    generated_at: datetime
    period_start: datetime | None = None
    period_end: datetime | None = None
    status: str = "generated"


class ReportHistoryListResponse(ORMModel):
    items: list[ReportHistoryRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)
