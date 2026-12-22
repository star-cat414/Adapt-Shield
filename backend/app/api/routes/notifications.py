"""Phase 13 notification center routes.

Every endpoint is authenticated and ownership-scoped: a user can only ever
see or mutate their own notifications (foreign IDs return an identical 404).
Notification actions never execute firewall/response operations.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.api.dependencies.permissions import require_permissions
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.notifications import (
    NotificationListResponse,
    NotificationPreferencesRead,
    NotificationPreferencesUpdate,
    NotificationRead,
    ReadAllRead,
    TelegramStatusRead,
    TelegramTestRead,
    UnreadCountRead,
)
from app.services import notification_service
from app.services.audit_service import safe_client_ip

router = APIRouter(tags=["notifications"])


@router.get("/notifications", response_model=NotificationListResponse, summary="List my notifications")
def list_notifications(
    category: str | None = Query(default=None, pattern="^(alert|incident|response|system)$"),
    read_status: str = Query(default="all", pattern="^(all|read|unread)$"),
    severity: str | None = Query(
        default=None, pattern="^(critical|high|medium|low|informational)$"
    ),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationListResponse:
    return notification_service.list_notifications(
        session, user=user, category=category, read_status=read_status,
        severity=severity, page=page, page_size=page_size,
    )


@router.get("/notifications/unread-count", response_model=UnreadCountRead, summary="My unread count")
def get_unread_count(
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> UnreadCountRead:
    return UnreadCountRead(unread_count=notification_service.unread_count(session, user=user))


@router.patch("/notifications/{notification_id}/read", response_model=NotificationRead, summary="Mark one read")
def mark_read(
    notification_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationRead:
    result = notification_service.mark_read(session, user=user, notification_id=notification_id)
    session.commit()
    return result


@router.post("/notifications/read-all", response_model=ReadAllRead, summary="Mark all read")
def mark_all_read(
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ReadAllRead:
    updated = notification_service.mark_all_read(
        session, user=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return ReadAllRead(updated=updated)


@router.delete("/notifications/{notification_id}", summary="Delete one notification")
def delete_notification(
    notification_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    notification_service.delete_notification(
        session, user=user, notification_id=notification_id, ip_address=safe_client_ip(request)
    )
    session.commit()
    return {"deleted": True}


@router.get(
    "/notification-preferences",
    response_model=NotificationPreferencesRead,
    summary="Get my notification preferences",
)
def get_preferences(
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationPreferencesRead:
    return notification_service.preferences_read(session, user)


@router.put(
    "/notification-preferences",
    response_model=NotificationPreferencesRead,
    summary="Update my notification preferences",
)
def update_preferences(
    payload: NotificationPreferencesUpdate,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> NotificationPreferencesRead:
    result = notification_service.update_preferences(
        session, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return result


@router.get(
    "/notifications/telegram/status",
    response_model=TelegramStatusRead,
    summary="Get Telegram channel status (no secrets)",
)
def get_telegram_status(
    session: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> TelegramStatusRead:
    return notification_service.telegram_status(session)


@router.post(
    "/notifications/telegram/test",
    response_model=TelegramTestRead,
    summary="Send a Telegram test message (admin)",
)
def send_test_telegram(
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
) -> TelegramTestRead:
    result = notification_service.send_test_telegram(
        session, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return result
