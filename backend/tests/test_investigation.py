"""Phase 11 investigation + threat-intelligence tests (mocked, DB-backed)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models import Alert, AuditLog, BlockedIP, Incident, ThreatIndicator, User
from app.models.role import Role
from app.services.investigation_service import normalize_indicator_value

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
BASE_TS = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)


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
def inv_engine() -> Iterator[Engine]:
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
def db_session(inv_engine: Engine) -> Iterator[Session]:
    connection = inv_engine.connect()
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
        ("administrator", "phase11-admin", "administrator"),
        ("analyst", "phase11-analyst", "analyst"),
        ("analyst2", "phase11-analyst2", "analyst"),
        ("operator", "phase11-operator", "operator"),
        ("viewer", "phase11-viewer", "viewer"),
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
        alert_timestamp=BASE_TS,
        raw_alert={"id": wazuh_id},
    )
    values.update(overrides)
    alert = Alert(**values)
    db_session.add(alert)
    db_session.flush()
    return alert


def create_incident(api: TestClient, headers: dict[str, str], **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"title": "Investigation target", "incident_type": "brute-force"}
    payload.update(overrides)
    response = api.post("/api/incidents", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_indicator_value_validation_unit() -> None:
    assert normalize_indicator_value("ip", "2001:db8::1") == "2001:db8::1"
    assert normalize_indicator_value("domain", "EXAMPLE.com.") == "example.com"
    assert normalize_indicator_value("hash", "A" * 64) == "a" * 64
    assert normalize_indicator_value("url", "https://example.com/a?x=1#frag") == "https://example.com/a?x=1"
    for kind, value in [
        ("ip", "not-an-ip"),
        ("domain", "bad_domain!"),
        ("url", "ftp://example.com"),
        ("url", "https://user:pass@example.com/"),
        ("hash", "xyz"),
        ("hash", "ab" * 10),
    ]:
        with pytest.raises(Exception):
            normalize_indicator_value(kind, value)


def test_contained_and_false_positive_lifecycle(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    incident = create_incident(api, headers)
    url = f"/api/incidents/{incident['id']}/status"

    assert api.patch(url, headers=headers, json={"status": "investigating"}).status_code == 200
    contained = api.patch(url, headers=headers, json={"status": "contained"})
    assert contained.status_code == 200 and contained.json()["status"] == "contained"
    assert contained.json()["progress_pct"] == 85

    # False positive requires an explanation.
    assert api.patch(url, headers=headers, json={"status": "false_positive"}).status_code == 422
    fp = api.patch(
        url, headers=headers,
        json={"status": "false_positive", "resolution_summary": "Benign scanner from lab host."},
    )
    assert fp.status_code == 200, fp.text
    assert fp.json()["progress_pct"] == 100

    # Reopening a false positive is administrator-only.
    assert api.patch(url, headers=headers, json={"status": "investigating"}).status_code == 403
    reopened = api.patch(url, headers=auth_header(users["administrator"]), json={"status": "investigating"})
    assert reopened.status_code == 200


def test_note_kinds_and_author_edit_rules(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    incident = create_incident(api, auth_header(users["analyst"]))
    notes_url = f"/api/incidents/{incident['id']}/notes"

    note = api.post(
        notes_url, headers=auth_header(users["analyst"]),
        json={"content": "Initial finding recorded.", "kind": "finding"},
    )
    assert note.status_code == 201, note.text
    assert note.json()["kind"] == "finding"
    note_id = note.json()["id"]

    # Another analyst cannot edit it; the author and admins can.
    assert api.put(
        f"{notes_url}/{note_id}", headers=auth_header(users["analyst2"]),
        json={"content": "Hijacked"},
    ).status_code == 403
    edited = api.put(
        f"{notes_url}/{note_id}", headers=auth_header(users["analyst"]),
        json={"content": "Updated finding with evidence.", "kind": "finding"},
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["content"] == "Updated finding with evidence."

    timeline = api.get(f"/api/incidents/{incident['id']}/timeline", headers=auth_header(users["analyst"]))
    actions = [event["action"] for event in timeline.json()["items"]]
    assert "incident.note_edited" in actions

    # Invalid kind is rejected at the schema boundary.
    bad = api.post(notes_url, headers=auth_header(users["analyst"]), json={"content": "x", "kind": "bogus"})
    assert bad.status_code == 422


def test_evidence_lifecycle_and_validation(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    alert = make_alert(db_session, "ev-alert-1")
    incident = create_incident(api, headers)
    evidence_url = f"/api/incidents/{incident['id']}/evidence"

    created = api.post(
        evidence_url, headers=headers,
        json={"kind": "alert_ref", "reference": alert.wazuh_alert_id, "description": "Primary alert"},
    )
    assert created.status_code == 201, created.text
    assert created.json()["reference"] == str(alert.id)  # canonicalized
    evidence_id = created.json()["id"]

    # Duplicate reference conflicts; invalid references are rejected.
    duplicate = api.post(
        evidence_url, headers=headers,
        json={"kind": "alert_ref", "reference": str(alert.id)},
    )
    assert duplicate.status_code == 409
    assert api.post(evidence_url, headers=headers, json={"kind": "ip", "reference": "not-an-ip"}).status_code == 422
    assert api.post(evidence_url, headers=headers, json={"kind": "alert_ref", "reference": "missing"}).status_code == 422
    assert api.post(evidence_url, headers=headers, json={"kind": "hash", "reference": "zz"}).status_code == 422

    log_ref = api.post(
        evidence_url, headers=headers,
        json={"kind": "log_ref", "reference": "/var/log/auth.log:1204"},
    )
    assert log_ref.status_code == 201

    listing = api.get(evidence_url, headers=headers)
    assert listing.json() and len(listing.json()) == 2
    detail = api.get(f"/api/incidents/{incident['id']}", headers=headers).json()
    assert len(detail["evidence"]) == 2

    removed = api.delete(f"{evidence_url}/{evidence_id}", headers=headers)
    assert removed.status_code == 200
    timeline = api.get(f"/api/incidents/{incident['id']}/timeline", headers=headers).json()
    actions = [event["action"] for event in timeline["items"]]
    assert "incident.evidence_added" in actions
    assert "incident.evidence_removed" in actions


def test_ip_investigation_uses_observed_telemetry(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    now = datetime.now(UTC)
    first = make_alert(db_session, "ipinv-1", alert_timestamp=now - timedelta(hours=2))
    make_alert(db_session, "ipinv-2", alert_timestamp=now - timedelta(hours=1))
    incident = create_incident(api, headers, alert_ids=[str(first.id)])
    db_session.add(
        BlockedIP(
            ip_address="203.0.113.66", reason="brute force campaign", source="manual",
            status="active", blocked_at=now - timedelta(minutes=30),
            expires_at=now + timedelta(minutes=30),
        )
    )
    db_session.flush()

    response = api.get(
        "/api/investigation/ip", headers=headers, params={"address": "203.0.113.66"}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["classification"] == "documentation"
    assert body["alert_count"] == 2
    assert body["incident_count"] == 1
    assert body["first_seen"] is not None and body["last_seen"] is not None
    assert body["firewall_blocked"] is True
    assert {a["wazuh_alert_id"] for a in body["recent_alerts"]} == {"ipinv-1", "ipinv-2"}
    assert body["related_incidents"][0]["id"] == incident["id"]
    assert any(c["category"] == "Authentication / Brute Force" for c in body["categories"])

    invalid = api.get("/api/investigation/ip", headers=headers, params={"address": "nope"})
    assert invalid.status_code == 422
    assert api.get("/api/investigation/ip", params={"address": "203.0.113.66"}).status_code == 401


def test_threat_indicator_crud_and_sync(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    now = datetime.now(UTC)
    for index in range(4):
        make_alert(
            db_session, f"sync-{index}", alert_timestamp=now - timedelta(minutes=index),
            rule_groups=["authentication_failures"],
        )

    created = api.post(
        "/api/threat-intel/indicators", headers=headers,
        json={
            "kind": "domain", "value": "Scanner.Example.COM.", "category": "recon",
            "confidence": "high", "source": "analyst", "comment": "Observed scanning",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["value"] == "scanner.example.com"
    indicator_id = created.json()["id"]

    duplicate = api.post(
        "/api/threat-intel/indicators", headers=headers,
        json={"kind": "domain", "value": "scanner.example.com"},
    )
    assert duplicate.status_code == 409

    updated = api.put(
        f"/api/threat-intel/indicators/{indicator_id}", headers=headers,
        json={"confidence": "low", "comment": "Downgraded after review"},
    )
    assert updated.status_code == 200
    assert updated.json()["confidence"] == "low"

    # Viewers are read-only for threat intelligence.
    assert api.post(
        "/api/threat-intel/indicators", headers=auth_header(users["viewer"]),
        json={"kind": "ip", "value": "198.51.100.9"},
    ).status_code == 403

    synced = api.post("/api/threat-intel/sync-from-alerts", headers=headers)
    assert synced.status_code == 200, synced.text
    assert synced.json()["created"] >= 1

    synced_again = api.post("/api/threat-intel/sync-from-alerts", headers=headers)
    assert synced_again.json()["created"] == 0
    assert synced_again.json()["updated"] >= 1

    deleted = api.delete(f"/api/threat-intel/indicators/{indicator_id}", headers=headers)
    assert deleted.status_code == 200
    assert db_session.scalar(select(func.count()).select_from(ThreatIndicator)) >= 1

    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action.like("threat_%"))
    ).all()
    assert audits
