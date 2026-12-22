"""PostgreSQL integration tests for the Phase 2 schema.

These tests require a disposable PostgreSQL database and are skipped unless
``TEST_DATABASE_URL`` is set. The URL is validated before any connection is made:

* the driver must be ``postgresql+psycopg``
* the database name must end with ``_test``
* the role must not be the PostgreSQL superuser

Each test runs inside an outer transaction that is rolled back afterwards, so no test
data is persisted.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models import (
    Alert,
    AuditLog,
    BlockedIP,
    Incident,
    ResponseAction,
    Role,
    User,
)

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_TABLES = {
    "ai_rule_recommendations",
    "alembic_version",
    "alerts",
    "attack_patterns",
    "audit_logs",
    "blocked_ips",
    "detection_rule_versions",
    "detection_rules",
    "incident_alerts",
    "incident_evidence",
    "incident_notes",
    "incidents",
    "ip_reputation_cache",
    "ip_whitelist",
    "latency_measurements",
    "notification_deliveries",
    "notification_preferences",
    "notifications",
    "policies",
    "response_actions",
    "roles",
    "rule_analyst_feedback",
    "rule_installation_history",
    "rule_simulation_results",
    "rule_validation_results",
    "scan_jobs",
    "scan_results",
    "system_status",
    "threat_indicators",
    "user_roles",
    "users",
}


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")

    try:
        url = make_url(raw)
    except Exception as exc:  # noqa: BLE001 - report an unsafe config, never connect
        pytest.fail(f"TEST_DATABASE_URL is not a valid SQLAlchemy URL: {exc}", pytrace=False)

    if url.drivername != "postgresql+psycopg":
        pytest.fail(
            "TEST_DATABASE_URL must use postgresql+psycopg:// so tests run against "
            "PostgreSQL with psycopg 3.",
            pytrace=False,
        )
    if not url.database or not url.database.endswith("_test"):
        pytest.fail(
            "Refusing to run destructive integration tests: the TEST_DATABASE_URL "
            "database name must end with '_test'.",
            pytrace=False,
        )
    if (url.username or "").lower() in {"postgres", "postgresql"}:
        pytest.fail(
            "Refusing to run integration tests as the PostgreSQL superuser.",
            pytrace=False,
        )

    return raw


@pytest.fixture(scope="session")
def test_engine() -> Iterator[Engine]:
    url = _guard_test_database_url()

    alembic_cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    alembic_cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(
        url,
        pool_pre_ping=True,
        connect_args={"options": "-c timezone=UTC"},
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(test_engine: Engine) -> Iterator[Session]:
    connection = test_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


def _expect_integrity_error(session: Session, action: Callable[[], Any]) -> None:
    """Assert that an action violates a database constraint.

    A nested savepoint isolates the failure so earlier writes in the test survive.
    """

    with pytest.raises((IntegrityError, DataError)):
        with session.begin_nested():
            action()
            session.flush()


def _make_alert(**overrides: Any) -> Alert:
    values: dict[str, Any] = {
        "rule_id": "5710",
        "rule_level": 10,
        "rule_description": "Multiple authentication failures",
        "alert_timestamp": datetime.now(UTC),
        "raw_alert": {"rule": {"id": "5710"}},
    }
    values.update(overrides)
    return Alert(**values)


def _make_incident(**overrides: Any) -> Incident:
    values: dict[str, Any] = {"title": "Brute-force attempt from external host"}
    values.update(overrides)
    return Incident(**values)


def test_schema_matches_models(test_engine: Engine) -> None:
    inspector = inspect(test_engine)

    assert set(inspector.get_table_names()) == EXPECTED_TABLES
    assert set(Base.metadata.tables) == EXPECTED_TABLES - {"alembic_version"}

    with test_engine.connect() as connection:
        index_definitions = {
            row[0]
            for row in connection.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE schemaname = 'public' "
                    "AND indexname = 'uq_blocked_ips_active_ip'"
                )
            )
        }
    assert index_definitions
    assert "WHERE" in index_definitions.pop()


def test_server_defaults_generate_uuid_and_timezone_timestamp(db_session: Session) -> None:
    db_session.execute(
        text(
            "INSERT INTO system_status (component_name, status) "
            "VALUES ('wazuh-manager', 'unknown')"
        )
    )

    row = db_session.execute(
        text("SELECT id, created_at FROM system_status WHERE component_name = 'wazuh-manager'")
    ).one()

    assert isinstance(row.id, UUID)
    assert row.created_at.tzinfo is not None
    assert row.created_at.utcoffset() == timedelta(0)


def test_user_role_many_to_many(db_session: Session) -> None:
    role = Role(name="analyst", description="Investigates alerts")
    user = User(
        username="analyst1",
        email="analyst1@example.test",
        hashed_password="$argon2id$placeholder",
    )
    user.roles.append(role)
    db_session.add(user)
    db_session.flush()

    loaded = db_session.scalar(select(User).where(User.username == "analyst1"))
    assert loaded is not None
    assert [item.name for item in loaded.roles] == ["analyst"]


def test_incident_alert_many_to_many(db_session: Session) -> None:
    alert = _make_alert()
    incident = _make_incident()
    incident.alerts.append(alert)
    db_session.add(incident)
    db_session.flush()

    loaded = db_session.scalar(select(Incident).where(Incident.id == incident.id))
    assert loaded is not None
    assert [item.id for item in loaded.alerts] == [alert.id]

    linked_at = db_session.execute(
        text(
            "SELECT linked_at FROM incident_alerts "
            "WHERE incident_id = :incident_id AND alert_id = :alert_id"
        ),
        {"incident_id": incident.id, "alert_id": alert.id},
    ).scalar_one()
    assert linked_at.tzinfo is not None


def test_alert_duplicate_wazuh_id_rejected(db_session: Session) -> None:
    db_session.add(_make_alert(wazuh_alert_id="wazuh-0001"))
    db_session.flush()

    _expect_integrity_error(
        db_session,
        lambda: db_session.add(_make_alert(wazuh_alert_id="wazuh-0001")),
    )


def test_alert_check_constraints(db_session: Session) -> None:
    _expect_integrity_error(
        db_session,
        lambda: db_session.add(_make_alert(rule_level=16)),
    )
    _expect_integrity_error(
        db_session,
        lambda: db_session.add(_make_alert(source_port=70000)),
    )
    _expect_integrity_error(
        db_session,
        lambda: db_session.add(_make_alert(source_ip="not-an-ip")),
    )


def test_valid_ipv4_and_ipv6_are_stored(db_session: Session) -> None:
    db_session.add(
        _make_alert(wazuh_alert_id="v4", source_ip="192.0.2.10", destination_ip="198.51.100.5")
    )
    db_session.add(
        _make_alert(wazuh_alert_id="v6", source_ip="2001:db8::10", destination_ip="2001:db8::20")
    )
    db_session.flush()

    stored = set(
        db_session.execute(
            text(
                "SELECT host(source_ip) FROM alerts "
                "WHERE wazuh_alert_id IN ('v4', 'v6')"
            )
        ).scalars()
    )
    assert stored == {"192.0.2.10", "2001:db8::10"}


def test_only_one_active_block_per_ip(db_session: Session) -> None:
    first = BlockedIP(ip_address="203.0.113.7", reason="SSH brute force")
    db_session.add(first)
    db_session.flush()

    _expect_integrity_error(
        db_session,
        lambda: db_session.add(BlockedIP(ip_address="203.0.113.7", reason="Duplicate block")),
    )

    first.status = "unblocked"
    db_session.flush()
    db_session.add(BlockedIP(ip_address="203.0.113.7", reason="Second incident"))
    db_session.flush()

    count = db_session.execute(
        text("SELECT count(*) FROM blocked_ips WHERE ip_address = '203.0.113.7'")
    ).scalar_one()
    assert count == 2


def test_incident_deletion_is_restricted_by_response_actions(db_session: Session) -> None:
    incident = _make_incident()
    db_session.add(incident)
    db_session.flush()
    db_session.add(
        ResponseAction(
            incident_id=incident.id,
            action_type="block_ip",
            target_ip="203.0.113.7",
        )
    )
    db_session.flush()

    _expect_integrity_error(db_session, lambda: db_session.delete(incident))


def test_audit_history_survives_user_deletion(db_session: Session) -> None:
    user = User(
        username="auditor",
        email="auditor@example.test",
        hashed_password="$argon2id$placeholder",
    )
    db_session.add(user)
    db_session.flush()

    log = AuditLog(
        user_id=user.id,
        action="incident.assign",
        resource_type="incident",
        resource_id="incident-1",
    )
    db_session.add(log)
    db_session.flush()
    log_id = log.id

    db_session.delete(user)
    db_session.flush()
    db_session.expire_all()

    stored = db_session.get(AuditLog, log_id)
    assert stored is not None
    assert stored.user_id is None
    assert stored.action == "incident.assign"


def test_database_health_endpoint_reports_connected(
    client: TestClient, db_session: Session
) -> None:
    url = make_url(os.environ["TEST_DATABASE_URL"])

    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    try:
        response = client.get("/api/system/database-health")
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 200
    assert response.json() == {"status": "connected", "database": url.database}
    assert "password" not in response.text.lower()
