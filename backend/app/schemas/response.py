"""Phase 9 automated-response API contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.models.enums import ResponseMode
from app.schemas.base import InputModel, ORMModel


class ResponseConfigRead(ORMModel):
    mode: str
    auto_block_enabled: bool = False
    dry_run: bool = True
    firewall_enabled: bool = False
    execution_allowed: bool = False
    execution_block_reason: str | None = None
    updated_by_id: UUID | None = None
    updated_at: datetime | None = None


class ResponseConfigUpdate(InputModel):
    mode: ResponseMode


class ResponseStatusRead(ResponseConfigRead):
    pending_approvals: int = Field(ge=0)
    active_blocks: int = Field(ge=0)
    expiring_soon: int = Field(ge=0)
    last_successful_action_at: datetime | None = None
    firewall_reachable: bool | None = None
    ufw_active: bool | None = None
    helper_dry_run: bool | None = None
    checked_at: datetime


class ResponseVirusTotalRead(ORMModel):
    reputation: str = "unknown"
    malicious_count: int = 0
    harmless_count: int = 0
    suspicious_count: int = 0
    threshold: int = 3
    eligible_for_review: bool = False
    manual_review: bool = True
    source: str = "unknown"
    error_class: str | None = None
    checked_at: str | None = None


class ResponseWhitelistRead(ORMModel):
    matched: bool = False
    value: str | None = None
    reason: str | None = None
    entry_id: str | None = None


class ResponseActionRead(ORMModel):
    id: UUID
    incident_id: UUID | None = None
    incident_number: str | None = None
    policy_id: UUID | None = None
    alert_id: UUID | None = None
    action_type: str
    target_ip: str | None = None
    execution_status: str
    execution_mode: str
    decision_type: str | None = None
    reason: str | None = None
    result: str | None = None
    error_message: str | None = None
    requested_by: UUID | None = None
    approved_by_id: UUID | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    executed_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    # Phase 16 enrichment (read-only, computed from alert/incident/details).
    detection_source: str | None = None
    rule_id: str | None = None
    severity: str | None = None
    virustotal: ResponseVirusTotalRead | None = None
    whitelist: ResponseWhitelistRead | None = None
    telegram_status: str | None = None


class ResponseActionListResponse(ORMModel):
    items: list[ResponseActionRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class ExpiringBlockRead(ORMModel):
    blocked_ip_id: UUID
    ip: str
    reason: str
    incident_id: UUID | None = None
    blocked_at: datetime
    expires_at: datetime


class ExpiringBlocksResponse(ORMModel):
    items: list[ExpiringBlockRead]
    total: int = Field(ge=0)
