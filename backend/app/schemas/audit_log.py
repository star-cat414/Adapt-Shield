"""Audit log request/response contracts."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field, IPvAnyAddress

from app.schemas.base import InputModel, ORMModel


class AuditLogCreate(InputModel):
    user_id: UUID | None = None
    action: str = Field(min_length=1, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str | None = Field(default=None, max_length=128)
    ip_address: IPvAnyAddress | None = None
    details: dict[str, Any] | None = None


class AuditLogRead(AuditLogCreate, ORMModel):
    id: UUID
    created_at: datetime
