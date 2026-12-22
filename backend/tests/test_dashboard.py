"""Phase 10 dashboard/audit endpoint tests + alerts category filter."""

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

from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models import Alert, AuditLog, BlockedIP, Incident, ResponseAction, User
from app.models.role import Role

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")
    try:
        url = make_url(raw)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"TEST_DATABASE_URL is not a valid URL: {exc}", pytrace=False)
    if url.drivername != "postgresql+psycopg":
        pytest.fail("TEST_DATABASE_URL must use postgresql+psycopg://.", pytrace=False)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    if (url.username or "").lower() in {"postgres", "postgresql"}:
        pytest.fail("Refusing to run as the PostgreSQL superuser.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def dashboard_engine() -> Iterator[Engine]:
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
def db_session(dashboard_engine: Engine) -> Iterator[Session]:
    connection = dashboard_engine.connect()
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
        ("administrator", "phase10-admin", "administrator"),
        ("analyst", "phase10-analyst", "analyst"),
        ("viewer", "phase10-viewer", "viewer"),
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


def _alert(db_session: Session, wazuh_id: str, **overrides: Any) -> Alert:
    now = datetime.now(UTC)
    values: dict[str, Any] = dict(
        wazuh_alert_id=wazuh_id,
        rule_id="5710",
        rule_level=12,
        rule_description="sshd brute force attempt",
        source_ip="203.0.113.66",
        destination_ip="192.0.2.10",
        protocol="tcp",
        agent_name="ubuntu-agent",
        alert_timestamp=now,
        raw_alert={"id": wazuh_id},
    )
    values.update(overrides)
    alert = Alert(**values)
    db_session.add(alert)
    db_session.flush()
    return alert


def test_dashboard_overview_aggregates(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    now = datetime.now(UTC)
    _alert(db_session, "dash-1", rule_level=13, alert_timestamp=now - timedelta(hours=1), decoder_name="sshd")
    _alert(
        db_session, "dash-2", rule_level=5, alert_timestamp=now - timedelta(hours=2),
        source_type="suricata", decoder_name="suricata", rule_groups=["suricata"],
    )
    _alert(db_session, "dash-old", rule_level=3, alert_timestamp=now - timedelta(days=3))
    db_session.add(
        Incident(title="Dash incident", severity="high", status="investigating", first_seen=now, last_seen=now)
    )
    db_session.add(
        BlockedIP(
            ip_address="203.0.113.66", reason="brute force campaign", source="manual",
            status="active", blocked_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(minutes=50),
        )
    )
    db_session.add(
        ResponseAction(
            action_type="block_ip", target_ip="203.0.113.66",
            execution_status="succeeded", execution_mode="manual",
        )
    )
    db_session.flush()

    response = api.get(
        "/api/dashboard/overview", headers=auth_header(users["viewer"]), params={"range_hours": 24}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["alerts_total"] == 2
    assert body["severity_counts"] == {"critical": 1, "high": 0, "medium": 1, "low": 0}
    assert body["incidents_total"] == 1 and body["incidents_active"] == 1
    assert body["incident_status_counts"] == {"investigating": 1}
    assert body["blocked_ips_active"] == 1
    assert body["responses_succeeded"] == 1
    assert body["pending_approvals"] == 0
    assert len(body["timeseries"]) >= 24
    assert sum(bucket["total"] for bucket in body["timeseries"]) == 2
    categories = {entry["category"] for entry in body["categories"]}
    assert "Suricata" in categories
    assert "Authentication / Brute Force" in categories
    assert sum(
        bucket["network"] + bucket["web"] + bucket["other"]
        for bucket in body["source_timeseries"]
    ) == 2
    assert body["top_source_ips"] == [{"source_ip": "203.0.113.66", "count": 2}]

    invalid = api.get(
        "/api/dashboard/overview", headers=auth_header(users["viewer"]), params={"range_hours": 12}
    )
    assert invalid.status_code == 422
    assert api.get("/api/dashboard/overview").status_code == 401


def test_audit_logs_listing_and_rbac(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    db_session.add(
        AuditLog(
            user_id=users["analyst"].id, action="incident.created",
            resource_type="incident", resource_id="inc-1", details={"severity": "high"},
        )
    )
    db_session.add(
        AuditLog(action="system.startup", resource_type="system", resource_id="api")
    )
    db_session.flush()

    admin = auth_header(users["administrator"])
    listing = api.get("/api/audit-logs", headers=admin)
    assert listing.status_code == 200, listing.text
    items = listing.json()["items"]
    assert listing.json()["total"] == 2
    created = next(item for item in items if item["action"] == "incident.created")
    assert created["username"] == "phase10-analyst"
    assert created["details"] == {"severity": "high"}

    filtered = api.get("/api/audit-logs", headers=admin, params={"action": "incident.created"})
    assert filtered.json()["total"] == 1

    # Audit read is administrator-only in the existing RBAC policy.
    assert api.get("/api/audit-logs", headers=auth_header(users["analyst"])).status_code == 403
    assert api.get("/api/audit-logs").status_code == 401


def test_alerts_category_filter(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    _alert(db_session, "cat-auth", rule_groups=["authentication_failures"])
    _alert(
        db_session, "cat-suricata", source_type="suricata", decoder_name="suricata",
        rule_groups=["suricata"], rule_description="ET SCAN nmap",
    )
    _alert(db_session, "cat-other", rule_description="scheduled backup completed", rule_groups=["backup"])

    by_category = api.get("/api/alerts", headers=headers, params={"category": "authentication"})
    assert by_category.status_code == 200, by_category.text
    ids = {item["wazuh_alert_id"] for item in by_category.json()["items"]}
    assert ids == {"cat-auth"}

    by_source = api.get("/api/alerts", headers=headers, params={"category": "suricata"})
    assert {item["wazuh_alert_id"] for item in by_source.json()["items"]} == {"cat-suricata"}


def test_dashboard_overview_short_ranges(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["viewer"])
    _alert(db_session, "range-now", rule_level=15)

    quarter = api.get("/api/dashboard/overview", headers=headers, params={"range_hours": 0.25})
    assert quarter.status_code == 200, quarter.text
    body = quarter.json()
    assert body["range_hours"] == 0.25
    assert body["alerts_total"] >= 1
    assert len(body["timeseries"]) >= 1
    assert sum(bucket["total"] for bucket in body["timeseries"]) >= 1

    one_hour = api.get("/api/dashboard/overview", headers=headers, params={"range_hours": 1})
    assert one_hour.status_code == 200, one_hour.text
    assert one_hour.json()["range_hours"] == 1

    invalid = api.get("/api/dashboard/overview", headers=headers, params={"range_hours": 2})
    assert invalid.status_code == 422
