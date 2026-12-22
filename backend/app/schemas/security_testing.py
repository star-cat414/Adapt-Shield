"""Security Testing Center contracts (Phase 19)."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from app.schemas.base import InputModel, ORMModel

ToolName = Literal["ping", "nmap", "nikto", "hydra"]


class PingCreate(InputModel):
    target: str = Field(min_length=1, max_length=255)
    count: int = Field(default=4, ge=1, le=20)


class NmapCreate(InputModel):
    target: str = Field(min_length=1, max_length=255)
    profile: Literal["host", "common", "full", "service"] = "common"


class NiktoCreate(InputModel):
    target: str = Field(min_length=1, max_length=512)
    timeout_sec: int = Field(default=60, ge=10, le=300)


class HydraCreate(InputModel):
    target: str = Field(min_length=1, max_length=255)
    username: str = Field(default="admin", min_length=1, max_length=64)
    # Predefined lab test credentials only — the dedicated test account on
    # the school portal (see runner). Never real user password lists.
    passwords: list[str] = Field(min_length=1, max_length=10)
    delay_seconds: float = Field(default=1.0, ge=0, le=10)


class ScanJobRead(ORMModel):
    id: UUID
    tool: str
    status: str
    target: str
    profile: str
    config: dict[str, Any] = Field(default_factory=dict)
    analyst_id: UUID | None = None
    summary: str
    error: str | None = None
    duration_seconds: float | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ScanResultRead(ORMModel):
    id: UUID
    job_id: UUID
    tool: str
    kind: str
    label: str
    detail: str
    severity: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ScanJobDetail(ScanJobRead):
    results: list[ScanResultRead] = Field(default_factory=list)


class ScanJobListResponse(ORMModel):
    items: list[ScanJobRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
