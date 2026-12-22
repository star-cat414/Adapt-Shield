"""Role request/response contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.schemas.base import InputModel, ORMModel


class RoleCreate(InputModel):
    name: str = Field(min_length=1, max_length=64)
    description: str | None = None


class RoleRead(ORMModel):
    id: UUID
    name: str
    description: str | None
    created_at: datetime
