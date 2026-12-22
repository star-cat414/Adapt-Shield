"""Phase 13 notification generation engine and in-app notification center.

Design invariants:

* Notifications are created only from real application events (alert
  ingestion, incident lifecycle, response engine outcomes, verified
  integration failures) — never from page views.
* Delivery is idempotent: a unique (recipient, dedupe_key) constraint plus
  per-recipient hourly storm caps prevent duplicates and floods.
* Failures never break the originating workflow: ``notify_safely`` wraps
  generation in a savepoint and swallows/logs errors.
* Critical alerts are always delivered in-app; lower severities honour
  per-user preferences.
* Clicking a notification only navigates — generation performs no firewall
  or SSH operation and never alters Phase 9 response modes/approvals.
"""

from __future__ import annotations

import logging
import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnExpressionArgument, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.core.permissions import Permission, permissions_for_roles
from app.integrations.telegram import TelegramClient, TelegramError
from app.models.alert import Alert
from app.models.notification import Notification, NotificationPreference
from app.models.notification_delivery import NotificationDelivery
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.notifications import (
    NotificationListResponse,
    NotificationPreferencesRead,
    NotificationPreferencesUpdate,
    NotificationRead,
    TelegramStatusRead,
    TelegramTestRead,
)
from app.services.audit_service import record_audit

logger = logging.getLogger("air.notifications")

# Storm prevention: no more than this many notifications of one event type
# per recipient per hour.
MAX_PER_EVENT_PER_HOUR = 50
REPEAT_ALERT_THRESHOLD = 5


def severity_for_alert_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    if level >= 1:
        return "low"
    return "informational"


def _clean(text: str, limit: int) -> str:
    cleaned = "".join(ch for ch in str(text) if ch not in {"\x00"})[:limit]
    return cleaned.strip()


# --------------------------------------------------------------------------- #
# Preferences
# --------------------------------------------------------------------------- #


def get_preferences(session: Session, user: User) -> NotificationPreference:
    pref = session.get(NotificationPreference, user.id)
    if pref is None:
        pref = NotificationPreference(user_id=user.id)
        session.add(pref)
        session.flush()
    return pref


def preferences_read(session: Session, user: User, settings: Settings | None = None) -> NotificationPreferencesRead:
    _ = settings  # retained for caller compatibility; delivery is in-app/Telegram only
    pref = session.get(NotificationPreference, user.id)
    if pref is None:
        return NotificationPreferencesRead(user_id=user.id)
    return NotificationPreferencesRead(
        user_id=user.id,
        alert_critical=pref.alert_critical,
        alert_high=pref.alert_high,
        incident_events=pref.incident_events,
        response_approvals=pref.response_approvals,
        response_executions=pref.response_executions,
        system_health=pref.system_health,
    )


def update_preferences(
    session: Session,
    *,
    actor: User,
    payload: NotificationPreferencesUpdate,
    ip_address: str | None,
    settings: Settings | None = None,
) -> NotificationPreferencesRead:
    pref = get_preferences(session, actor)
    changed: list[str] = []
    for field in (
        "alert_critical", "alert_high", "incident_events", "response_approvals",
        "response_executions", "system_health",
    ):
        value = getattr(payload, field)
        if value is not None and value != getattr(pref, field):
            setattr(pref, field, bool(value))
            changed.append(field)
    session.flush()
    record_audit(
        session,
        action="notification.preferences_updated",
        resource_type="notification_preferences",
        resource_id=str(actor.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={"changed_fields": sorted(changed)},
    )
    session.flush()
    return preferences_read(session, actor, settings)


def _preference_allows(pref: NotificationPreference | None, *, category: str, event_type: str, severity: str) -> bool:
    if category == "alert" and severity == "critical":
        return True  # critical security events always remain visible in-app
    if pref is None:
        return True
    if category == "alert":
        return bool(pref.alert_high) if severity == "high" else True
    if category == "incident":
        return bool(pref.incident_events)
    if category == "response":
        if event_type in {"response.approval_required", "response.approved", "response.rejected"}:
            return bool(pref.response_approvals)
        return bool(pref.response_executions)
    if category == "system":
        return bool(pref.system_health)
    return True


# --------------------------------------------------------------------------- #
# Recipient resolution
# --------------------------------------------------------------------------- #


def _users_with_permission(session: Session, permission: Permission) -> list[User]:
    users = session.scalars(select(User).where(User.is_active.is_(True))).all()
    return [
        user for user in users
        if permission in permissions_for_roles(role.name for role in user.roles)
    ]


# --------------------------------------------------------------------------- #
# Telegram (optional, disabled by default)
# --------------------------------------------------------------------------- #


def _delivery_row(session: Session, dedupe_key: str) -> NotificationDelivery | None:
    return session.scalar(
        select(NotificationDelivery).where(
            NotificationDelivery.channel == "telegram",
            NotificationDelivery.dedupe_key == dedupe_key,
        )
    )


def _record_delivery(
    session: Session,
    *,
    dedupe_key: str,
    status: str,
    error_class: str | None,
) -> None:
    try:
        with session.begin_nested():
            row = _delivery_row(session, dedupe_key)
            if row is None:
                row = NotificationDelivery(
                    channel="telegram",
                    dedupe_key=dedupe_key,
                    status=status,
                    error_class=error_class,
                    attempted_at=datetime.now(UTC),
                )
                session.add(row)
            else:
                row.status = status
                row.error_class = error_class
                row.attempted_at = datetime.now(UTC)
            session.flush()
    except Exception:  # noqa: BLE001 - delivery audit must never break the workflow
        logger.warning("Telegram delivery audit could not be recorded.")


def deliver_telegram_event(
    session: Session,
    *,
    dedupe_key: str,
    title: str,
    description: str,
    severity: str,
    settings: Settings | None = None,
    client: TelegramClient | None = None,
) -> str:
    """Best-effort Telegram delivery. Returns a safe status string.

    Never raises: a failure is recorded and the caller's transaction is not
    affected. When the channel is disabled this is a clean no-op.
    """

    settings = settings or get_settings()
    key = _clean(dedupe_key, 255)
    if not settings.telegram_configured:
        return "disabled"

    existing = _delivery_row(session, key)
    if existing is not None and existing.status == "sent":
        return "sent"

    text = f"[AIR-SOC] {severity.upper()}: {_clean(title, 200)}\n\n{_clean(description, 3500)}"
    status = "failed"
    error_class: str | None = None
    owns_client = client is None
    try:
        if client is None:
            client = TelegramClient.from_settings(settings)
        client.send_message(text)
        status = "sent"
    except TelegramError as exc:
        error_class = exc.category.value
        logger.warning(
            "Telegram delivery failed event=%s category=%s", key, exc.category.value
        )
    except Exception as exc:  # noqa: BLE001 - never break the workflow
        error_class = "unexpected_error"
        logger.warning("Telegram delivery crashed event=%s error=%s", key, type(exc).__name__)
    finally:
        if owns_client and client is not None and hasattr(client, "close"):
            client.close()

    _record_delivery(session, dedupe_key=key, status=status, error_class=error_class)
    return status


def telegram_status_for(
    session: Session,
    dedupe_key: str,
    *,
    settings: Settings | None = None,
) -> str:
    settings = settings or get_settings()
    if not settings.telegram_configured:
        return "disabled"
    row = _delivery_row(session, _clean(dedupe_key, 255))
    if row is None:
        return "not_sent"
    if row.status == "failed" and row.error_class:
        return f"failed:{row.error_class}"
    return row.status


def telegram_status_for_response(
    session: Session,
    response_id: uuid.UUID,
    *,
    settings: Settings | None = None,
) -> str:
    """Return the latest Telegram status for any event of one response action."""

    settings = settings or get_settings()
    if not settings.telegram_configured:
        return "disabled"
    prefix = f"response:{response_id}:"
    row = session.scalar(
        select(NotificationDelivery)
        .where(
            NotificationDelivery.channel == "telegram",
            NotificationDelivery.dedupe_key.like(f"{prefix}%"),
        )
        .order_by(NotificationDelivery.attempted_at.desc())
        .limit(1)
    )
    if row is None:
        return "not_sent"
    if row.status == "failed" and row.error_class:
        return f"failed:{row.error_class}"
    return row.status


def telegram_status(
    session: Session, *, settings: Settings | None = None
) -> TelegramStatusRead:
    """Safe Telegram channel status for the dashboard (no secrets, ever)."""

    settings = settings or get_settings()
    row = session.scalar(
        select(NotificationDelivery)
        .where(NotificationDelivery.channel == "telegram")
        .order_by(NotificationDelivery.attempted_at.desc())
        .limit(1)
    )
    return TelegramStatusRead(
        enabled=settings.telegram_enabled,
        configured=settings.telegram_configured,
        last_status=row.status if row else None,
        last_error_class=row.error_class if row else None,
        last_attempted_at=row.attempted_at if row else None,
    )


def send_test_telegram(
    session: Session,
    *,
    actor: User,
    ip_address: str | None,
    settings: Settings | None = None,
) -> TelegramTestRead:
    """Send one operator-requested Telegram test message (admins only).

    Returns a safe status instead of raising when the channel is disabled,
    so the dashboard can explain the state. Never logs the token/chat id.
    """

    settings = settings or get_settings()
    status = deliver_telegram_event(
        session,
        dedupe_key=f"telegram-test:{uuid.uuid4()}",
        title="Telegram test notification",
        description=(
            "This is a test message from the AIR-SOC dashboard. "
            "No security event occurred; this only verifies Telegram delivery."
        ),
        severity="info",
        settings=settings,
    )
    record_audit(
        session,
        action="notification.telegram_test_requested",
        resource_type="notification",
        resource_id=str(actor.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={"status": status},
    )
    session.flush()
    return TelegramTestRead(sent=status == "sent", status=status)


# --------------------------------------------------------------------------- #
# Core creation
# --------------------------------------------------------------------------- #


def create_notifications(
    session: Session,
    *,
    event_type: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    dedupe_key: str,
    related_entity_type: str | None = None,
    related_entity_id: str | None = None,
    recipient_ids: list[uuid.UUID] | None = None,
    permission: Permission | None = None,
    exclude_user_ids: list[uuid.UUID] | None = None,
    settings: Settings | None = None,
) -> list[Notification]:
    settings = settings or get_settings()
    if recipient_ids is not None:
        wanted = set(recipient_ids)
        users = [
            user for user in session.scalars(
                select(User).where(User.id.in_(wanted), User.is_active.is_(True))
            ).all()
        ]
    elif permission is not None:
        users = _users_with_permission(session, permission)
    else:
        users = []
    excluded = set(exclude_user_ids or [])
    users = [user for user in users if user.id not in excluded]
    if not users:
        return []

    prefs = {
        pref.user_id: pref
        for pref in session.scalars(
            select(NotificationPreference).where(
                NotificationPreference.user_id.in_([user.id for user in users])
            )
        ).all()
    }
    now = datetime.now(UTC)
    created: list[tuple[Notification, User]] = []
    for user in users:
        pref = prefs.get(user.id)
        if not _preference_allows(pref, category=category, event_type=event_type, severity=severity):
            continue
        recent = session.scalar(
            select(func.count()).select_from(Notification).where(
                Notification.recipient_id == user.id,
                Notification.event_type == event_type,
                Notification.created_at >= now - timedelta(hours=1),
            )
        ) or 0
        if int(recent) >= MAX_PER_EVENT_PER_HOUR:
            continue
        notification = Notification(
            recipient_id=user.id,
            event_type=event_type,
            category=category,
            severity=severity,
            title=_clean(title, 255),
            description=_clean(description, 2000),
            related_entity_type=related_entity_type,
            related_entity_id=str(related_entity_id)[:128] if related_entity_id else None,
            dedupe_key=_clean(dedupe_key, 255),
            created_at=now,
        )
        try:
            with session.begin_nested():
                session.add(notification)
                session.flush()
        except IntegrityError:
            continue  # duplicate delivery — idempotency constraint won
        created.append((notification, user))

    return [item for item, _user in created]


def notify_safely(session: Session, **kwargs: Any) -> list[Notification]:
    """Best-effort generation contained in a savepoint.

    A failure rolls back only to the savepoint, leaving any caller
    transaction (incident creation, response execution, ...) intact.
    """
    try:
        with session.begin_nested():
            return create_notifications(session, **kwargs)
    except Exception:  # noqa: BLE001 - notification failure must never break callers
        logger.warning("Notification generation failed for event_type=%s", kwargs.get("event_type"))
        return []


# --------------------------------------------------------------------------- #
# Event triggers
# --------------------------------------------------------------------------- #


def notify_alert_created(session: Session, alert: Alert, settings: Settings | None = None) -> None:
    severity = severity_for_alert_level(int(alert.rule_level))
    if severity not in {"critical", "high"}:
        return
    notify_safely(
        session,
        settings=settings,
        event_type="alert.new",
        category="alert",
        severity=severity,
        title=f"New {severity} alert",
        description=_clean(str(alert.rule_description), 500),
        dedupe_key=f"alert:{alert.id}",
        related_entity_type="alert",
        related_entity_id=str(alert.id),
        permission=Permission.ALERTS_READ,
    )


def notify_alerts_created(session: Session, alerts: list[Alert], settings: Settings | None = None) -> None:
    for alert in alerts:
        notify_alert_created(session, alert, settings=settings)
        # Repeated suspicious activity: same source/rule at least N times in the last hour.
        if alert.source_ip and alert.rule_id:
            since = datetime.now(UTC) - timedelta(hours=1)
            count = session.scalar(
                select(func.count()).select_from(Alert).where(
                    Alert.source_ip == alert.source_ip,
                    Alert.rule_id == alert.rule_id,
                    Alert.alert_timestamp >= since,
                )
            ) or 0
            if int(count) >= REPEAT_ALERT_THRESHOLD:
                hour_bucket = datetime.now(UTC).strftime("%Y%m%d%H")
                notify_safely(
                    session,
                    settings=settings,
                    event_type="alert.repeated_activity",
                    category="alert",
                    severity=severity_for_alert_level(int(alert.rule_level)),
                    title="Repeated suspicious activity",
                    description=(
                        f"{count} alert(s) for rule {alert.rule_id} from {alert.source_ip} "
                        "in the last hour."
                    ),
                    dedupe_key=f"alert-repeat:{alert.source_ip}:{alert.rule_id}:{hour_bucket}",
                    related_entity_type="alert",
                    related_entity_id=str(alert.id),
                    permission=Permission.ALERTS_READ,
                )


def _incident_recipients(session: Session, incident: Any, actor: User | None) -> list[uuid.UUID] | None:
    if getattr(incident, "assigned_user_id", None):
        return [incident.assigned_user_id]
    return None  # fall back to permission-based resolution by caller


def notify_incident_created(
    session: Session, incident: Any, actor: User | None, settings: Settings | None = None
) -> None:
    recipients = _incident_recipients(session, incident, actor)
    notify_safely(
        session,
        settings=settings,
        event_type="incident.created",
        category="incident",
        severity=str(incident.severity),
        title=f"Incident {incident.incident_number} created",
        description=_clean(str(incident.title), 500),
        dedupe_key=f"incident:{incident.id}:created",
        related_entity_type="incident",
        related_entity_id=str(incident.id),
        recipient_ids=recipients,
        permission=None if recipients is not None else Permission.INCIDENTS_READ,
        exclude_user_ids=[actor.id] if actor is not None else [],
    )
    deliver_telegram_event(
        session,
        settings=settings,
        dedupe_key=f"incident:{incident.id}:created",
        title=f"Incident {incident.incident_number} created",
        description=str(incident.title),
        severity=str(incident.severity),
    )


def notify_incident_assigned(session: Session, incident: Any, actor: User, settings: Settings | None = None) -> None:
    if not getattr(incident, "assigned_user_id", None):
        return
    notify_safely(
        session,
        settings=settings,
        event_type="incident.assigned",
        category="incident",
        severity=str(incident.severity),
        title=f"Incident {incident.incident_number} assigned to you",
        description=_clean(str(incident.title), 500),
        dedupe_key=f"incident:{incident.id}:assigned:{incident.assigned_user_id}",
        related_entity_type="incident",
        related_entity_id=str(incident.id),
        recipient_ids=[incident.assigned_user_id],
        exclude_user_ids=[actor.id] if incident.assigned_user_id != actor.id else [],
    )


def notify_incident_severity_increased(
    session: Session, incident: Any, actor: User, *, from_severity: str, settings: Settings | None = None
) -> None:
    order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if order.get(str(incident.severity), 0) <= order.get(from_severity, 0):
        return
    recipients = _incident_recipients(session, incident, actor)
    notify_safely(
        session,
        settings=settings,
        event_type="incident.severity_increased",
        category="incident",
        severity=str(incident.severity),
        title=f"Incident {incident.incident_number} severity increased",
        description=f"Severity raised from {from_severity} to {incident.severity}: {_clean(str(incident.title), 300)}",
        dedupe_key=f"incident:{incident.id}:severity:{from_severity}->{incident.severity}:{_stamp(incident)}",
        related_entity_type="incident",
        related_entity_id=str(incident.id),
        recipient_ids=recipients,
        permission=None if recipients is not None else Permission.INCIDENTS_READ,
        exclude_user_ids=[actor.id],
    )


def notify_incident_status(
    session: Session, incident: Any, actor: User, *, from_status: str, to_status: str, settings: Settings | None = None
) -> None:
    event_types = {
        "contained": "incident.contained",
        "resolved": "incident.resolved",
        "false_positive": "incident.false_positive",
    }
    event_type = event_types.get(to_status, "incident.status_changed")
    titles = {
        "contained": f"Incident {incident.incident_number} contained",
        "resolved": f"Incident {incident.incident_number} resolved",
        "false_positive": f"Incident {incident.incident_number} marked false positive",
    }
    recipients = _incident_recipients(session, incident, actor)
    notify_safely(
        session,
        settings=settings,
        event_type=event_type,
        category="incident",
        severity=str(incident.severity),
        title=titles.get(to_status, f"Incident {incident.incident_number} status changed"),
        description=f"Status changed from {from_status} to {to_status}: {_clean(str(incident.title), 300)}",
        dedupe_key=f"incident:{incident.id}:status:{from_status}->{to_status}:{_stamp(incident)}",
        related_entity_type="incident",
        related_entity_id=str(incident.id),
        recipient_ids=recipients,
        permission=None if recipients is not None else Permission.INCIDENTS_READ,
        exclude_user_ids=[actor.id],
    )


def _stamp(entity: Any) -> str:
    updated = getattr(entity, "updated_at", None)
    return updated.isoformat() if isinstance(updated, datetime) else datetime.now(UTC).isoformat()


def notify_response_event(
    session: Session,
    row: ResponseAction,
    *,
    kind: str,
    actor: User | None = None,
    settings: Settings | None = None,
) -> None:
    target = str(row.target_ip) if row.target_ip is not None else "unknown target"
    mapping = {
        "approval_required": (
            "response.approval_required", "high",
            f"Response approval required for {target}",
            Permission.FIREWALL_EXECUTE,
        ),
        "approved": (
            "response.approved", "medium",
            f"Response action approved for {target}",
            Permission.FIREWALL_READ,
        ),
        "rejected": (
            "response.rejected", "medium",
            f"Response action rejected for {target}",
            Permission.FIREWALL_READ,
        ),
        "executed": (
            "response.executed", "high",
            f"Response executed against {target}",
            Permission.FIREWALL_READ,
        ),
        "failed": (
            "response.failed", "critical",
            f"Response execution failed for {target}",
            Permission.FIREWALL_READ,
        ),
        "expired": (
            "response.block_expired", "medium",
            f"Temporary firewall block expired for {target}",
            Permission.FIREWALL_READ,
        ),
    }
    if kind not in mapping:
        return
    event_type, severity, title, permission = mapping[kind]
    reason = _clean(str(row.reason or ""), 300)
    description = f"{title} ({row.action_type}). {reason}".strip()
    notify_safely(
        session,
        settings=settings,
        event_type=event_type,
        category="response",
        severity=severity,
        title=title,
        description=description,
        dedupe_key=f"response:{row.id}:{event_type}:{_stamp(row)}",
        related_entity_type="response_action",
        related_entity_id=str(row.id),
        permission=permission,
        exclude_user_ids=[actor.id] if actor is not None else [],
    )
    deliver_telegram_event(
        session,
        settings=settings,
        dedupe_key=f"response:{row.id}:{kind}",
        title=title,
        description=description,
        severity=severity,
    )


def notify_system_health(
    session: Session,
    *,
    component: str,
    detail: str,
    settings: Settings | None = None,
) -> None:
    """Notify administrators of a *verified* integration failure.

    Callers must only invoke this for statuses obtained from an actual probe
    or failed integration run — never for speculative health claims.
    """
    notify_safely(
        session,
        settings=settings,
        event_type="system.health_failed",
        category="system",
        severity="high",
        title=f"Integration unavailable: {component}",
        description=_clean(detail, 500),
        dedupe_key=f"system:{component}:failed:{datetime.now(UTC).strftime('%Y%m%d%H')}",
        related_entity_type="system_component",
        related_entity_id=component,
        permission=Permission.SYSTEM_HEALTH_READ,
    )


# --------------------------------------------------------------------------- #
# Notification center CRUD (ownership enforced)
# --------------------------------------------------------------------------- #


def _to_read(item: Notification) -> NotificationRead:
    return NotificationRead(
        id=item.id,
        recipient_id=item.recipient_id,
        event_type=item.event_type,
        category=item.category,
        severity=item.severity,
        title=item.title,
        description=item.description,
        related_entity_type=item.related_entity_type,
        related_entity_id=item.related_entity_id,
        read_at=item.read_at,
        is_read=item.read_at is not None,
        created_at=item.created_at,
    )


def list_notifications(
    session: Session,
    *,
    user: User,
    category: str | None = None,
    read_status: str = "all",
    severity: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> NotificationListResponse:
    conditions: list[ColumnExpressionArgument[bool]] = [Notification.recipient_id == user.id]
    if category:
        conditions.append(Notification.category == category)
    if severity:
        conditions.append(Notification.severity == severity)
    if read_status == "unread":
        conditions.append(Notification.read_at.is_(None))
    elif read_status == "read":
        conditions.append(Notification.read_at.is_not(None))
    total = session.scalar(
        select(func.count()).select_from(Notification).where(*conditions)
    ) or 0
    unread = session.scalar(
        select(func.count()).select_from(Notification).where(
            Notification.recipient_id == user.id, Notification.read_at.is_(None)
        )
    ) or 0
    rows = session.scalars(
        select(Notification)
        .where(*conditions)
        .order_by(Notification.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return NotificationListResponse(
        items=[_to_read(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
        unread_count=int(unread),
    )


def unread_count(session: Session, *, user: User) -> int:
    return int(
        session.scalar(
            select(func.count()).select_from(Notification).where(
                Notification.recipient_id == user.id, Notification.read_at.is_(None)
            )
        ) or 0
    )


def _own_or_404(session: Session, *, user: User, notification_id: uuid.UUID) -> Notification:
    item = session.get(Notification, notification_id)
    if item is None or item.recipient_id != user.id:
        # Identical 404 for foreign IDs — no IDOR/oracle leak.
        raise NotFoundError("Notification not found.")
    return item


def mark_read(session: Session, *, user: User, notification_id: uuid.UUID) -> NotificationRead:
    item = _own_or_404(session, user=user, notification_id=notification_id)
    if item.read_at is None:
        item.read_at = datetime.now(UTC)
        session.flush()
    return _to_read(item)


def mark_all_read(session: Session, *, user: User, ip_address: str | None) -> int:
    now = datetime.now(UTC)
    rows = session.scalars(
        select(Notification).where(
            Notification.recipient_id == user.id, Notification.read_at.is_(None)
        )
    ).all()
    for row in rows:
        row.read_at = now
    session.flush()
    record_audit(
        session,
        action="notification.read_all",
        resource_type="notification",
        resource_id=str(user.id),
        user_id=user.id,
        ip_address=ip_address,
        details={"updated": len(rows)},
    )
    session.flush()
    return len(rows)


def delete_notification(
    session: Session, *, user: User, notification_id: uuid.UUID, ip_address: str | None
) -> None:
    item = _own_or_404(session, user=user, notification_id=notification_id)
    event_type = item.event_type
    session.delete(item)
    session.flush()
    record_audit(
        session,
        action="notification.deleted",
        resource_type="notification",
        resource_id=str(notification_id),
        user_id=user.id,
        ip_address=ip_address,
        details={"event_type": event_type},
    )
    session.flush()
