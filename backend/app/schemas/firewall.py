"""Phase 8 firewall API contracts. No SSH configuration is ever exposed."""

from datetime import datetime
from uuid import UUID

from pydantic import Field, IPvAnyAddress, field_validator

from app.schemas.base import InputModel, ORMModel


class FirewallHealthRead(ORMModel):
    configured: bool
    enabled: bool
    reachable: bool
    dry_run: bool = True
    helper_dry_run: bool | None = None
    ufw_active: bool | None = None
    error_category: str | None = None
    detail: str | None = None
    checked_at: datetime


class UfwRuleRead(ORMModel):
    number: int | None = None
    to_text: str
    action: str
    from_text: str
    comment: str | None = None


class FirewallStatusRead(ORMModel):
    active: bool
    rules: list[UfwRuleRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    helper_dry_run: bool | None = None
    checked_at: datetime


class FirewallRulesRead(ORMModel):
    rules: list[UfwRuleRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    checked_at: datetime


class FirewallBlockRequest(InputModel):
    ip: IPvAnyAddress
    reason: str = Field(min_length=10, max_length=500)
    incident_id: UUID | None = None

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise ValueError("reason must be at least 10 characters.")
        return cleaned


class FirewallUnblockRequest(InputModel):
    ip: IPvAnyAddress
    reason: str = Field(min_length=10, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise ValueError("reason must be at least 10 characters.")
        return cleaned


class FirewallBlockResult(ORMModel):
    action_id: UUID | None = None
    blocked_ip_id: UUID | None = None
    ip: str
    dry_run: bool
    executed: bool
    verified: bool
    status: str
    message: str


class BlockedIPReadOut(ORMModel):
    id: UUID
    ip_address: str
    reason: str
    source: str
    status: str
    incident_id: UUID | None = None
    blocked_at: datetime
    expires_at: datetime | None = None
    unblocked_at: datetime | None = None
    created_at: datetime


class BlockedIPListResponse(ORMModel):
    items: list[BlockedIPReadOut]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class FirewallActionRead(ORMModel):
    id: UUID
    incident_id: UUID | None = None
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
    executed_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime


class FirewallActionListResponse(ORMModel):
    items: list[FirewallActionRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)
