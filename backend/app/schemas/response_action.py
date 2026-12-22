"""Response action request/response contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import AwareDatetime, Field, IPvAnyAddress, model_validator

from app.models.enums import (
    ResponseActionType,
    ResponseExecutionMode,
    ResponseExecutionStatus,
)
from app.schemas.base import InputModel, ORMModel


class ResponseActionCreate(InputModel):
    incident_id: UUID | None = None
    action_type: ResponseActionType
    target_ip: IPvAnyAddress | None = None
    policy_id: UUID | None = None
    alert_id: UUID | None = None
    decision_type: str | None = Field(default=None, max_length=32)
    reason: str | None = None
    evaluation_details: dict[str, Any] | None = None
    dedupe_key: str | None = Field(default=None, max_length=128)
    approved_by_id: UUID | None = None
    approved_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    execution_status: ResponseExecutionStatus = ResponseExecutionStatus.PENDING
    execution_mode: ResponseExecutionMode = ResponseExecutionMode.MANUAL
    requested_by: UUID | None = None
    executed_at: AwareDatetime | None = None
    completed_at: AwareDatetime | None = None
    result: str | None = None
    error_message: str | None = None
    request_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_timeline(self) -> "ResponseActionCreate":
        if self.executed_at and self.completed_at and self.completed_at < self.executed_at:
            raise ValueError("completed_at cannot be earlier than executed_at.")
        return self


class ResponseActionRead(ResponseActionCreate, ORMModel):
    id: UUID
    created_at: datetime
