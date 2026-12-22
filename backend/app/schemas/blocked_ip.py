"""Blocked IP request/response contracts."""

from datetime import UTC, datetime
from uuid import UUID

from pydantic import AwareDatetime, Field, IPvAnyAddress, model_validator

from app.models.enums import BlockedIPSource, BlockedIPStatus
from app.schemas.base import InputModel, ORMModel


class BlockedIPCreate(InputModel):
    ip_address: IPvAnyAddress
    reason: str = Field(min_length=1)
    source: BlockedIPSource = BlockedIPSource.MANUAL
    status: BlockedIPStatus = BlockedIPStatus.ACTIVE
    incident_id: UUID | None = None
    blocked_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_expiry(self) -> "BlockedIPCreate":
        if self.expires_at is not None:
            reference = self.blocked_at or datetime.now(UTC)
            if self.expires_at <= reference:
                raise ValueError("expires_at must be after blocked_at.")
        return self


class BlockedIPRead(BlockedIPCreate, ORMModel):
    id: UUID
    unblocked_at: datetime | None
    created_at: datetime
