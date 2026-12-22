"""Whitelist API contracts (Phase 16)."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.schemas.base import InputModel, ORMModel


class WhitelistEntryRead(ORMModel):
    id: UUID
    value: str
    kind: str
    reason: str
    is_active: bool
    expires_at: datetime | None = None
    created_by_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class WhitelistEntryCreate(InputModel):
    value: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=1000)
    expires_at: datetime | None = None


class WhitelistEntryUpdate(InputModel):
    reason: str | None = Field(default=None, min_length=1, max_length=1000)
    is_active: bool | None = None
    expires_at: datetime | None = None


class WhitelistListResponse(ORMModel):
    items: list[WhitelistEntryRead]
    total: int = Field(ge=0)
