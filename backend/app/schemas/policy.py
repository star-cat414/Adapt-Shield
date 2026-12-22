"""Phase 7 policy-management and evaluation contracts.

Conditions are declarative, validated data (see
:mod:`app.services.policy_engine.schemas`) — never executable code. Legacy
threshold columns remain required for backwards compatibility and fill any
gaps in `conditions` during evaluation.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field

from app.models.enums import PolicyActionType
from app.schemas.base import InputModel, ORMModel
from app.services.policy_engine.schemas import PolicyConditions


class PolicyCreateRequest(InputModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=5000)
    severity_threshold: int = Field(ge=0, le=15)
    max_alert_count: int = Field(ge=1, le=10_000)
    time_window_seconds: int = Field(ge=1, le=86_400)
    action_type: PolicyActionType
    is_enabled: bool = False
    requires_approval: bool = True
    priority: int = Field(default=100, ge=0, le=1000)
    policy_category: str | None = Field(default=None, max_length=64)
    conditions: PolicyConditions | None = None
    excluded_source_ips: list[str] = Field(default_factory=list, max_length=100)
    excluded_destination_ips: list[str] = Field(default_factory=list, max_length=100)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86_400)
    block_duration_seconds: int | None = Field(default=None, ge=0, le=604_800)


class PolicyUpdateRequest(InputModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=5000)
    severity_threshold: int | None = Field(default=None, ge=0, le=15)
    max_alert_count: int | None = Field(default=None, ge=1, le=10_000)
    time_window_seconds: int | None = Field(default=None, ge=1, le=86_400)
    action_type: PolicyActionType | None = None
    is_enabled: bool | None = None
    requires_approval: bool | None = None
    priority: int | None = Field(default=None, ge=0, le=1000)
    policy_category: str | None = Field(default=None, max_length=64)
    conditions: PolicyConditions | None = None
    excluded_source_ips: list[str] | None = Field(default=None, max_length=100)
    excluded_destination_ips: list[str] | None = Field(default=None, max_length=100)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86_400)
    block_duration_seconds: int | None = Field(default=None, ge=0, le=604_800)


class PolicyStatusRequest(InputModel):
    is_enabled: bool


class PolicyEvaluateRequest(InputModel):
    alert_id: str = Field(min_length=1, max_length=160)
    incident_id: UUID | None = None


class PolicyRead(ORMModel):
    id: UUID
    name: str
    description: str | None = None
    severity_threshold: int
    max_alert_count: int
    time_window_seconds: int
    action_type: str
    is_enabled: bool
    requires_approval: bool
    priority: int = 100
    policy_category: str | None = None
    conditions: dict[str, Any] | None = None
    excluded_source_ips: list[str] = Field(default_factory=list)
    excluded_destination_ips: list[str] = Field(default_factory=list)
    cooldown_seconds: int | None = None
    block_duration_seconds: int | None = None
    version: int = 1
    last_triggered_at: datetime | None = None
    created_by: UUID | None = None
    created_at: datetime
    updated_at: datetime


class PolicyListResponse(ORMModel):
    items: list[PolicyRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class PolicyDecisionRead(ORMModel):
    decision_id: UUID
    matched_policy_id: UUID | None = None
    matched_policy_name: str | None = None
    policy_version: int | None = None
    alert_id: UUID | None = None
    wazuh_alert_id: str | None = None
    incident_id: UUID | None = None
    target_ip: str | None = None
    decision_type: str
    intended_action: str | None = None
    reason: str
    approval_required: bool = False
    execution_status: str
    execution_mode: str = "dry_run"
    evaluation_timestamp: datetime
    executed_at: datetime | None = None
    result: str | None = None
    explanation: dict[str, Any] = Field(default_factory=dict)


class EvaluationListResponse(ORMModel):
    items: list[PolicyDecisionRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


# Backwards-compatible aliases for the Phase 2 contract names.
PolicyCreate = PolicyCreateRequest
