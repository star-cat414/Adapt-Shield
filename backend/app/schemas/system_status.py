"""System status request/response contracts."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import AwareDatetime, Field

from app.models.enums import SystemComponentStatus
from app.schemas.base import InputModel, ORMModel


class SystemStatusCreate(InputModel):
    component_name: str = Field(min_length=1, max_length=64)
    status: SystemComponentStatus = SystemComponentStatus.UNKNOWN
    last_checked: AwareDatetime | None = None
    details: dict[str, Any] | None = None


class SystemStatusRead(SystemStatusCreate, ORMModel):
    id: UUID
    created_at: datetime
    updated_at: datetime
