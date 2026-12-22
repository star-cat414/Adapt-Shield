"""Phase 12 reports & analytics tests (mocked/no live integrations)."""

from __future__ import annotations

import csv
import io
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
from app.services import reports_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
NOW = datetime.now(UTC)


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
def reports_engine() -> Iterator[Engine]:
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
def db_session(reports_engine: Engine) -> Iterator[Session]:
    connection = reports_engine.connect()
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
        ("administrator", "phase12-admin", "administrator"),
        ("analyst", "phase12-analyst", "analyst"),
        ("viewer", "phase12-viewer", "viewer"),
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
        rule_level=12,
        rule_description="sshd brute force attempt",
        source_ip="203.0.113.66",
        destination_ip="192.0.2.10",
        protocol="tcp",
        agent_name="ubuntu-agent",
        decoder_name="sshd",
        source_type="wazuh",
        rule_groups=["authentication_failures"],
        alert_timestamp=NOW - timedelta(hours=1),
        raw_alert={"id": wazuh_id},
    )
    values.update(overrides)
    alert = Alert(**values)
    db_session.add(alert)
    db_session.flush()
    return alert


def seed_overview_data(db_session: Session) -> None:
    make_alert(db_session, "rep-1", rule_level=13, alert_timestamp=NOW - timedelta(hours=1))
    make_alert(
        db_session, "rep-2", rule_level=5, alert_timestamp=NOW - timedelta(hours=2),
        source_type="suricata", decoder_name="suricata", rule_groups=["suricata"],
        rule_description="ET SCAN nmap",
    )
    make_alert(db_session, "rep-old", rule_level=1, alert_timestamp=NOW - timedelta(days=10))
    db_session.add(
        Incident(
            title="Seeded incident", severity="high", status="investigating",
            first_seen=NOW - timedelta(hours=1), last_seen=NOW - timedelta(minutes=30),
        )
    )
    db_session.add(
        BlockedIP(
            ip_address="203.0.113.66", reason="brute force campaign", source="manual",
            status="active", blocked_at=NOW - timedelta(minutes=20),
            expires_at=NOW + timedelta(minutes=40),
        )
    )
    db_session.add(
        ResponseAction(
            action_type="block_ip", target_ip="203.0.113.66",
            execution_status="succeeded", execution_mode="manual",
        )
    )
    db_session.add(
        ResponseAction(
            action_type="block_ip", target_ip="198.51.100.9",
            execution_status="failed", execution_mode="manual",
            error_message="helper_error: denied",
        )
    )
    db_session.flush()


def test_reports_overview_aggregates_and_filters(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_overview_data(db_session)
    headers = auth_header(users["analyst"])

    response = api.get("/api/reports/overview", headers=headers, params={"range_hours": 24})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["alerts_total"] == 2
    assert body["severity_counts"] == {
        "critical": 1, "high": 0, "medium": 1, "low": 0, "informational": 0
    }
    assert body["incidents_total"] == 1 and body["incidents_active"] == 1
    assert body["blocked_ips_active"] == 1
    assert body["responses_succeeded"] == 1 and body["responses_failed"] == 1
    assert body["firewall_blocks_created"] == 1
    assert sum(bucket["total"] for bucket in body["timeseries"]) == 2
    categories = {entry["category"] for entry in body["categories"]}
    assert "Suricata" in categories and "Authentication / Brute Force" in categories

    critical_only = api.get(
        "/api/reports/overview", headers=headers,
        params={"range_hours": 24, "severity": "critical"},
    )
    assert critical_only.json()["alerts_total"] == 1
    assert critical_only.json()["severity_counts"]["critical"] == 1

    suricata_only = api.get(
        "/api/reports/overview", headers=headers,
        params={"range_hours": 24, "category": "suricata"},
    )
    assert suricata_only.json()["alerts_total"] == 1

    custom = api.get(
        "/api/reports/overview", headers=headers,
        params={
            "start_time": (NOW - timedelta(days=2)).isoformat(),
            "end_time": NOW.isoformat(),
        },
    )
    assert custom.status_code == 200
    assert custom.json()["alerts_total"] == 2

    invalid = api.get(
        "/api/reports/overview", headers=headers,
        params={
            "start_time": (NOW - timedelta(days=200)).isoformat(),
            "end_time": NOW.isoformat(),
        },
    )
    assert invalid.status_code == 422
    naive = api.get(
        "/api/reports/overview", headers=headers,
        params={"start_time": "2026-12-09T00:00:00", "end_time": "2026-12-09T01:00:00"},
    )
    assert naive.status_code == 422
    assert api.get("/api/reports/overview", params={"range_hours": 24}).status_code == 401


def test_csv_export_escaping_limits_and_audit_type_rbac(
    api: TestClient, db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_alert(db_session, "csv-1", rule_description="=2+5+cmd|calc")
    make_alert(db_session, "csv-2", rule_description="normal alert")
    make_alert(db_session, "csv-old", alert_timestamp=NOW - timedelta(days=5))

    admin = auth_header(users["administrator"])
    response = api.post(
        "/api/reports/export/csv", headers=admin,
        json={"report_type": "alerts", "range_hours": 24},
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0][0] == "id"
    descriptions = {row[6] for row in rows[1:]}
    assert "'=2+5+cmd|calc" in descriptions  # formula-injection escaped
    assert len(rows) == 3  # header + 2 in-range alerts

    # Row-limit truncation is reported via header.
    monkeypatch.setattr(reports_service, "EXPORT_ROW_LIMIT", 1)
    limited = api.post(
        "/api/reports/export/csv", headers=admin,
        json={"report_type": "alerts", "range_hours": 24},
    )
    assert limited.headers.get("x-export-truncated") == "true"
    monkeypatch.undo()

    # Audit exports additionally require audit:read (administrator only).
    analyst_audit = api.post(
        "/api/reports/export/csv", headers=auth_header(users["analyst"]),
        json={"report_type": "audit", "range_hours": 24},
    )
    assert analyst_audit.status_code == 403

    history = api.get("/api/reports/history", headers=admin)
    assert history.status_code == 200
    entries = history.json()["items"]
    assert entries and entries[0]["report_type"] == "alerts"
    assert entries[0]["export_format"] == "csv"
    assert entries[0]["generated_by_username"] == "phase12-admin"

    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "report.generated")
    ).all()
    assert audits


def test_pdf_export_is_valid_and_seeded(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_overview_data(db_session)
    response = api.post(
        "/api/reports/export/pdf", headers=auth_header(users["administrator"]),
        json={"report_type": "overview", "range_hours": 24},
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/pdf")
    assert response.content.startswith(b"%PDF")
    assert len(response.content) > 2000
    assert b"%%EOF" in response.content
    # ReportLab encodes page text streams; the document title metadata and
    # page tree are the stable structural markers.
    assert b"/Title (AIR/SOC overview report)" in response.content
    assert response.content.count(b"/Type /Page") >= 1

    viewer_pdf = api.post(
        "/api/reports/export/pdf", headers=auth_header(users["viewer"]),
        json={"report_type": "firewall", "range_hours": 24},
    )
    assert viewer_pdf.status_code == 200  # reports:read includes viewer role
    assert api.post("/api/reports/export/pdf", json={"report_type": "overview"}).status_code == 401
