"""Phase 13 notification tests (mocked/no live integrations)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models import Alert, AuditLog, Incident, Notification, ResponseAction, User
from app.models.role import Role
from app.services import notification_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
NOW = datetime.now(UTC)


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")
    url = make_url(raw)
    if url.drivername != "postgresql+psycopg":
        pytest.fail("TEST_DATABASE_URL must use postgresql+psycopg://.", pytrace=False)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    if (url.username or "").lower() in {"postgres", "postgresql"}:
        pytest.fail("Refusing to run as the PostgreSQL superuser.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def engine_fixture() -> Iterator[Engine]:
    url = _guard_test_database_url()
    alembic_cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    alembic_cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(alembic_cfg, "head")
    engine = create_engine(url, pool_pre_ping=True, connect_args={"options": "-c timezone=UTC"})
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(engine_fixture: Engine) -> Iterator[Session]:
    connection = engine_fixture.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def users(db_session: Session) -> dict[str, User]:
    seed_default_roles(db_session)
    db_session.flush()
    roles = {role.name: role for role in db_session.scalars(select(Role)).all()}
    created: dict[str, User] = {}
    for key, username, role_name in (
        ("administrator", "phase13-admin", "administrator"),
        ("analyst", "phase13-analyst", "analyst"),
        ("operator", "phase13-operator", "operator"),
        ("viewer", "phase13-viewer", "viewer"),
    ):
        user = User(
            username=username,
            email=f"{username}@example.com",
            hashed_password=hash_password(STRONG_PASSWORD),
            is_active=True,
        )
        user.roles = [roles[role_name]]
        db_session.add(user)
        created[key] = user
    db_session.flush()
    return created


def auth_header(user: User) -> dict[str, str]:
    token, _ = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def api(db_session: Session) -> Iterator[TestClient]:
    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def make_alert(db_session: Session, wazuh_id: str, **overrides: Any) -> Alert:
    values: dict[str, Any] = dict(
        wazuh_alert_id=wazuh_id,
        rule_id="5710",
        rule_level=13,
        rule_description="sshd brute force attempt",
        source_ip="203.0.113.66",
        destination_ip="192.0.2.10",
        protocol="tcp",
        agent_name="ubuntu-agent",
        decoder_name="sshd",
        source_type="wazuh",
        alert_timestamp=NOW - timedelta(minutes=5),
        raw_alert={"id": wazuh_id},
    )
    values.update(overrides)
    alert = Alert(**values)
    db_session.add(alert)
    db_session.flush()
    return alert


def make_incident(db_session: Session, **overrides: Any) -> Incident:
    values: dict[str, Any] = dict(
        title="Brute force campaign",
        severity="critical",
        status="new",
        incident_type="authentication",
        first_seen=NOW - timedelta(hours=1),
        last_seen=NOW - timedelta(minutes=10),
    )
    values.update(overrides)
    incident = Incident(**values)
    db_session.add(incident)
    db_session.flush()
    return incident


def notifications_for(db_session: Session, user: User) -> list[Notification]:
    return db_session.scalars(
        select(Notification)
        .where(Notification.recipient_id == user.id)
        .order_by(Notification.created_at, Notification.id)
    ).all()


def test_alert_and_incident_notifications_with_ownership(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    alert = make_alert(db_session, "notif-alert-1", rule_level=13)
    notification_service.notify_alert_created(db_session, alert)
    db_session.flush()

    analyst = users["analyst"]
    items = notifications_for(db_session, analyst)
    assert items and items[0].event_type == "alert.new"
    assert items[0].severity == "critical"
    assert items[0].related_entity_id == str(alert.id)

    # Dedupe: generating the same event again must not duplicate.
    notification_service.notify_alert_created(db_session, alert)
    db_session.flush()
    assert len(notifications_for(db_session, analyst)) == 1

    headers = auth_header(analyst)
    listing = api.get("/api/notifications", headers=headers)
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["unread_count"] == 1 and body["total"] == 1
    notif_id = body["items"][0]["id"]

    count = api.get("/api/notifications/unread-count", headers=headers)
    assert count.json()["unread_count"] == 1

    # Ownership: another user sees nothing and gets an identical 404.
    other = api.get("/api/notifications", headers=auth_header(users["viewer"]))
    other_items = [i for i in other.json()["items"] if i["id"] == notif_id]
    assert other_items == []
    foreign = api.patch(f"/api/notifications/{notif_id}/read", headers=auth_header(users["viewer"]))
    assert foreign.status_code == 404
    foreign_delete = api.delete(f"/api/notifications/{notif_id}", headers=auth_header(users["viewer"]))
    assert foreign_delete.status_code == 404

    read = api.patch(f"/api/notifications/{notif_id}/read", headers=headers)
    assert read.status_code == 200 and read.json()["is_read"] is True
    assert api.get("/api/notifications/unread-count", headers=headers).json()["unread_count"] == 0

    unread_filter = api.get("/api/notifications?read_status=unread", headers=headers)
    assert unread_filter.json()["total"] == 0
    read_filter = api.get("/api/notifications?read_status=read", headers=headers)
    assert read_filter.json()["total"] == 1

    # Incident lifecycle events notify the assignee.
    incident = make_incident(
        db_session, assigned_user_id=users["operator"].id, created_by_id=users["analyst"].id
    )
    notification_service.notify_incident_created(db_session, incident, users["analyst"])
    notification_service.notify_incident_assigned(db_session, incident, users["analyst"])
    notification_service.notify_incident_status(
        db_session, incident, users["analyst"], from_status="new", to_status="contained"
    )
    db_session.flush()
    operator_events = {n.event_type for n in notifications_for(db_session, users["operator"])}
    assert {"incident.created", "incident.assigned", "incident.contained"} <= operator_events

    # Unauthenticated access is rejected.
    assert api.get("/api/notifications").status_code == 401


def test_preferences_filtering_and_critical_always_visible(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    analyst = users["analyst"]
    headers = auth_header(analyst)
    prefs = api.get("/api/notification-preferences", headers=headers)
    assert prefs.status_code == 200
    assert prefs.json()["alert_high"] is True
    assert "email_enabled" not in prefs.json()
    assert "email_globally_configured" not in prefs.json()
    assert "email_globally_enabled" not in prefs.json()

    updated = api.put(
        "/api/notification-preferences", headers=headers, json={"alert_high": False}
    )
    assert updated.status_code == 200 and updated.json()["alert_high"] is False
    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "notification.preferences_updated")
    ).all()
    assert audits

    high = make_alert(db_session, "notif-high-1", rule_level=9)
    notification_service.notify_alert_created(db_session, high)
    db_session.flush()
    assert notifications_for(db_session, analyst) == []  # high suppressed by preference

    critical = make_alert(db_session, "notif-crit-1", rule_level=14)
    notification_service.notify_alert_created(db_session, critical)
    db_session.flush()
    items = notifications_for(db_session, analyst)
    assert len(items) == 1 and items[0].severity == "critical"  # critical always visible


def test_response_and_system_notifications_and_storm_cap(
    api: TestClient, db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    row = ResponseAction(
        action_type="block_ip", target_ip="203.0.113.66",
        execution_status="pending_approval", execution_mode="manual",
        reason="Brute force threshold reached",
    )
    db_session.add(row)
    db_session.flush()
    notification_service.notify_response_event(db_session, row, kind="approval_required", actor=users["analyst"])
    db_session.flush()
    operator_events = {n.event_type for n in notifications_for(db_session, users["operator"])}
    assert "response.approval_required" in operator_events  # firewall:execute holder

    notification_service.notify_response_event(db_session, row, kind="failed", actor=users["operator"])
    db_session.flush()
    analyst_events = {n.event_type for n in notifications_for(db_session, users["analyst"])}
    assert "response.failed" in analyst_events

    notification_service.notify_system_health(
        db_session, component="wazuh-indexer", detail="Indexer probe failed (verified)."
    )
    db_session.flush()
    admin_events = {n.event_type for n in notifications_for(db_session, users["administrator"])}
    assert "system.health_failed" in admin_events

    # Mark-all-read + delete round trip.
    headers = auth_header(users["administrator"])
    result = api.post("/api/notifications/read-all", headers=headers)
    assert result.status_code == 200 and result.json()["updated"] >= 1
    assert api.get("/api/notifications/unread-count", headers=headers).json()["unread_count"] == 0
    first_id = api.get("/api/notifications?page_size=1", headers=headers).json()["items"][0]["id"]
    deleted = api.delete(f"/api/notifications/{first_id}", headers=headers)
    assert deleted.status_code == 200
    assert api.get(f"/api/notifications/{first_id}", headers=headers).status_code in (404, 405)

    # Storm cap: at most MAX_PER_EVENT_PER_HOUR per recipient/event type.
    monkeypatch.setattr(notification_service, "MAX_PER_EVENT_PER_HOUR", 2)
    for index in range(5):
        notification_service.notify_safely(
            db_session,
            event_type="alert.new",
            category="alert",
            severity="critical",
            title="Storm",
            description="storm test",
            dedupe_key=f"storm:{index}",
            related_entity_type="alert",
            related_entity_id=f"storm-{index}",
            recipient_ids=[users["viewer"].id],
        )
    db_session.flush()
    viewer_alerts = [
        n for n in notifications_for(db_session, users["viewer"]) if n.dedupe_key.startswith("storm:")
    ]
    assert len(viewer_alerts) == 2


def test_email_delivery_feature_is_removed(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    analyst = users["analyst"]
    headers = auth_header(analyst)

    # The delivery endpoint and service entry points no longer exist. The
    # path still matches /notifications/{notification_id} for other verbs,
    # so POST correctly reports method-not-allowed.
    assert api.post("/api/notifications/test-email", headers=headers, json={}).status_code == 405
    assert not hasattr(notification_service, "_deliver_email")
    assert not hasattr(notification_service, "_maybe_send_email")
    assert not hasattr(notification_service, "send_test_email")

    # Legacy preference payloads are rejected by the strict input schema,
    # while the remaining in-app notification creation still works.
    assert api.put(
        "/api/notification-preferences",
        headers=headers,
        json={"email_enabled": True},
    ).status_code == 422

    notification_service.notify_safely(
        db_session,
        event_type="alert.new",
        category="alert",
        severity="critical",
        title="In-app delivery remains",
        description="email delivery removed",
        dedupe_key="no-email-delivery:1",
        related_entity_type="alert",
        related_entity_id="no-email-delivery-1",
        recipient_ids=[analyst.id],
    )
    db_session.flush()
    assert any(n.dedupe_key == "no-email-delivery:1" for n in notifications_for(db_session, analyst))


def test_notification_failure_never_breaks_ingestion_hook(
    db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> list[Notification]:
        raise RuntimeError("synthetic notification failure")

    monkeypatch.setattr(notification_service, "create_notifications", boom)
    alert = make_alert(db_session, "notif-isolation-1", rule_level=13)
    # notify_safely must swallow and leave the caller's transaction usable.
    result = notification_service.notify_safely(
        db_session,
        event_type="alert.new",
        category="alert",
        severity="critical",
        title="Isolation",
        description="must not break ingestion",
        dedupe_key=f"alert:{alert.id}",
        related_entity_type="alert",
        related_entity_id=str(alert.id),
        permission=None,
        recipient_ids=[users["analyst"].id],
    )
    assert result == []
    # The alert itself is untouched by the notification failure.
    assert db_session.get(Alert, alert.id) is not None


def test_telegram_status_and_test_endpoints(
    api: TestClient, users: dict[str, User]
) -> None:
    # Status is readable by any signed-in user and never leaks secrets.
    # The test-suite environment pins TELEGRAM_ENABLED=false.
    status = api.get(
        "/api/notifications/telegram/status", headers=auth_header(users["viewer"])
    )
    assert status.status_code == 200, status.text
    body = status.json()
    assert body["enabled"] is False
    assert body["configured"] is False
    assert "token" not in status.text.lower()
    assert "chat_id" not in status.text.lower()
    assert api.get("/api/notifications/telegram/status").status_code == 401

    # Test send is administrator-only.
    forbidden = api.post(
        "/api/notifications/telegram/test", headers=auth_header(users["viewer"])
    )
    assert forbidden.status_code == 403

    # Disabled channel: clean no-op result, no external call is made.
    sent = api.post(
        "/api/notifications/telegram/test", headers=auth_header(users["administrator"])
    )
    assert sent.status_code == 200, sent.text
    assert sent.json() == {"sent": False, "status": "disabled"}
