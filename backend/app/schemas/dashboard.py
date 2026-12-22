"""Phase 10 dashboard aggregation contracts (read-only, real DB data)."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.schemas.base import ORMModel


class DashboardTimeBucket(ORMModel):
    bucket: datetime
    total: int = Field(ge=0)
    critical: int = Field(ge=0)
    high: int = Field(ge=0)
    medium: int = Field(ge=0)
    low: int = Field(ge=0)


class DashboardCategoryCount(ORMModel):
    category: str
    count: int = Field(ge=0)


class DashboardResponseBucket(ORMModel):
    bucket: datetime
    succeeded: int = Field(ge=0)
    failed: int = Field(ge=0)
    simulated: int = Field(ge=0)
    pending: int = Field(ge=0)


class DashboardSourceBucket(ORMModel):
    bucket: datetime
    network: int = Field(ge=0)
    web: int = Field(ge=0)
    other: int = Field(ge=0)


class DashboardTopIp(ORMModel):
    source_ip: str
    count: int = Field(ge=0)


class DashboardOverviewRead(ORMModel):
    range_hours: float
    generated_at: datetime
    alerts_total: int = Field(ge=0)
    alerts_previous_total: int = Field(ge=0)
    alerts_trend_pct: float | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    timeseries: list[DashboardTimeBucket] = Field(default_factory=list)
    categories: list[DashboardCategoryCount] = Field(default_factory=list)
    incidents_total: int = Field(ge=0)
    incidents_active: int = Field(ge=0)
    incident_status_counts: dict[str, int] = Field(default_factory=dict)
    blocked_ips_active: int = Field(ge=0)
    responses_succeeded: int = Field(ge=0)
    responses_failed: int = Field(ge=0)
    responses_simulated: int = Field(ge=0)
    pending_approvals: int = Field(ge=0)
    response_activity: list[DashboardResponseBucket] = Field(default_factory=list)
    source_timeseries: list[DashboardSourceBucket] = Field(default_factory=list)
    top_source_ips: list[DashboardTopIp] = Field(default_factory=list)


class AuditLogRead(ORMModel):
    id: UUID
    user_id: UUID | None = None
    username: str | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    ip_address: str | None = None
    details: dict | None = None
    created_at: datetime


class AuditLogListResponse(ORMModel):
    items: list[AuditLogRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)
