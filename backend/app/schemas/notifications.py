"""Phase 13 notification center contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.schemas.base import InputModel, ORMModel


class NotificationRead(ORMModel):
    id: UUID
    recipient_id: UUID
    event_type: str
    category: str
    severity: str
    title: str
    description: str
    related_entity_type: str | None = None
    related_entity_id: str | None = None
    read_at: datetime | None = None
    is_read: bool = False
    created_at: datetime


class NotificationListResponse(ORMModel):
    items: list[NotificationRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)
    unread_count: int = Field(ge=0)


class UnreadCountRead(ORMModel):
    unread_count: int = Field(ge=0)


class ReadAllRead(ORMModel):
    updated: int = Field(ge=0)


class NotificationPreferencesRead(ORMModel):
    user_id: UUID
    alert_critical: bool = True
    alert_high: bool = True
    incident_events: bool = True
    response_approvals: bool = True
    response_executions: bool = True
    system_health: bool = True


class NotificationPreferencesUpdate(InputModel):
    alert_critical: bool | None = None
    alert_high: bool | None = None
    incident_events: bool | None = None
    response_approvals: bool | None = None
    response_executions: bool | None = None
    system_health: bool | None = None


class TelegramStatusRead(ORMModel):
    enabled: bool
    configured: bool
    last_status: str | None = None
    last_error_class: str | None = None
    last_attempted_at: datetime | None = None


class TelegramTestRead(ORMModel):
    sent: bool
    status: str
