"""Phase 6 incident-management tests.

PostgreSQL API tests require ``TEST_DATABASE_URL`` (database name ending in
``_test``) and are skipped otherwise. Each test runs in a rolled-back outer
transaction on the disposable test database.
"""

from __future__ import annotations

import os
import re
import uuid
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
from app.models import Alert, AuditLog, Incident, User
from app.models.role import Role
from app.services.incident_service import suggest_severity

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
def incident_engine() -> Iterator[Engine]:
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
def db_session(incident_engine: Engine) -> Iterator[Session]:
    connection = incident_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def seeded_roles(db_session: Session) -> dict[str, Role]:
    seed_default_roles(db_session)
    db_session.flush()
    return {role.name: role for role in db_session.scalars(select(Role)).all()}


@pytest.fixture()
def users(db_session: Session, seeded_roles: dict[str, Role]) -> dict[str, User]:
    created: dict[str, User] = {}
    for key, username, role_name, active in (
        ("administrator", "phase6-admin", "administrator", True),
        ("analyst", "phase6-analyst", "analyst", True),
        ("analyst2", "phase6-analyst2", "analyst", True),
        ("operator", "phase6-operator", "operator", True),
        ("viewer", "phase6-viewer", "viewer", True),
        ("inactive", "phase6-inactive", "analyst", False),
    ):
        user = User(
            username=username,
            email=f"{username}@example.com",
            hashed_password=hash_password(STRONG_PASSWORD),
            is_active=active,
        )
        user.roles = [seeded_roles[role_name]]
        db_session.add(user)
        created[key] = user
    db_session.flush()
    return created


def auth_header(user: User) -> dict[str, str]:
    token, _ = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}


def make_alert(
    db_session: Session,
    wazuh_id: str,
    *,
    level: int = 10,
    ts: datetime = BASE_TS,
    source_ip: str = "203.0.113.50",
    agent_name: str = "ubuntu-agent",
) -> Alert:
    alert = Alert(
        wazuh_alert_id=wazuh_id,
        rule_id="5710",
        rule_level=level,
        rule_description=f"Test alert {wazuh_id}",
        source_ip=source_ip,
        destination_ip="192.168.56.10",
        source_port=51000,
        destination_port=22,
        protocol="tcp",
        agent_name=agent_name,
        alert_timestamp=ts,
        raw_alert={"id": wazuh_id},
    )
    db_session.add(alert)
    db_session.flush()
    return alert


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


def create_incident(api: TestClient, headers: dict[str, str], **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"title": "SSHD brute force", "incident_type": "brute-force"}
    payload.update(overrides)
    response = api.post("/api/incidents", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


# --------------------------------------------------------------------------- #
# CRUD, numbering, statistics
# --------------------------------------------------------------------------- #


def test_severity_suggestion_mapping() -> None:
    assert [suggest_severity(level) for level in (0, 6, 7, 9, 10, 11, 12, 15)] == [
        "informational", "low", "medium", "medium", "high", "high", "critical", "critical",
    ]


def test_create_incident_manual_and_from_alerts(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    alert = make_alert(db_session, "wazuh-a1", level=12)

    created = create_incident(api, headers, alert_ids=[alert.wazuh_alert_id])
    assert created["status"] == "new"
    assert created["severity"] == "critical"  # derived from level 12
    assert re.fullmatch(r"INC-\d{4}-\d{6}", created["incident_number"])
    assert created["alert_count"] == 1
    assert created["created_by_id"] == str(users["analyst"].id)

    second = create_incident(api, headers, title="Manual only")
    assert second["incident_number"] != created["incident_number"]
    assert second["severity"] == "medium"  # documented default without alerts

    detail = api.get(f"/api/incidents/{created['id']}", headers=headers)
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert [a["wazuh_alert_id"] for a in body["alerts"]] == ["wazuh-a1"]
    assert body["allowed_statuses"] == ["false_positive", "investigating", "open"]
    audit = db_session.scalar(
        select(AuditLog).where(
            AuditLog.action == "incident.created",
            AuditLog.resource_id == created["id"],
        )
    )
    assert audit is not None and audit.user_id == users["analyst"].id


def test_manual_severity_not_overwritten_by_association(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    critical_alert = make_alert(db_session, "wazuh-a2", level=15)
    low_alert = make_alert(db_session, "wazuh-a3", level=3, ts=BASE_TS + timedelta(minutes=5))

    created = create_incident(api, headers, severity="low", alert_ids=[str(low_alert.id)])
    assert created["severity"] == "low"

    associated = api.post(
        f"/api/incidents/{created['id']}/alerts",
        headers=headers,
        json={"alert_ids": [str(critical_alert.id)]},
    )
    assert associated.status_code == 200, associated.text
    assert associated.json()["severity"] == "low"


def test_list_filtering_pagination_and_sorting(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    analyst2 = users["analyst2"]
    first = create_incident(
        api, headers, title="Alpha brute force", severity="high",
        source_ip="203.0.113.50", assigned_user_id=str(analyst2.id),
    )
    create_incident(api, headers, title="Beta scan", severity="low", source_ip="198.51.100.9")
    third = create_incident(api, headers, title="Gamma web attack", severity="critical")
    api.patch(
        f"/api/incidents/{third['id']}/status", headers=headers,
        json={"status": "open"},
    )

    listing = api.get("/api/incidents", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["total"] == 3

    searched = api.get("/api/incidents", headers=headers, params={"search": "brute"})
    assert [i["id"] for i in searched.json()["items"]] == [first["id"]]

    by_severity = api.get("/api/incidents", headers=headers, params={"severity": "low"})
    assert by_severity.json()["total"] == 1

    by_ip = api.get("/api/incidents", headers=headers, params={"source_ip": "203.0.113.50"})
    assert [i["id"] for i in by_ip.json()["items"]] == [first["id"]]

    by_assignee = api.get(
        "/api/incidents", headers=headers, params={"assigned_user_id": str(analyst2.id)}
    )
    assert by_assignee.json()["total"] == 1

    page_two = api.get(
        "/api/incidents", headers=headers,
        params={"page": 2, "page_size": 2, "sort_by": "title", "sort_order": "asc"},
    ).json()
    assert page_two["total"] == 3 and page_two["pages"] == 2
    assert page_two["items"][0]["title"] == "Gamma web attack"

    invalid_ip = api.get("/api/incidents", headers=headers, params={"source_ip": "nope"})
    assert invalid_ip.status_code == 422


def test_statistics_counts(api: TestClient, db_session: Session, users: dict[str, User]) -> None:
    headers = auth_header(users["administrator"])
    analyst = create_incident(api, headers, severity="high", assigned_user_id=str(users["analyst"].id))
    create_incident(api, headers, severity="low")
    third = create_incident(api, headers, severity="critical")
    api.patch(f"/api/incidents/{analyst['id']}/status", headers=headers, json={"status": "open"})
    api.patch(
        f"/api/incidents/{third['id']}/status", headers=headers,
        json={"status": "investigating", "resolution_summary": "n/a"},
    )

    stats = api.get("/api/incidents/statistics", headers=headers)
    assert stats.status_code == 200, stats.text
    body = stats.json()
    assert body["total"] == 3
    assert body["new"] == 1
    assert body["open"] == 1
    assert body["investigating"] == 1
    assert body["critical"] == 1 and body["high"] == 1 and body["low"] == 1
    assert body["unassigned"] == 2
    assert body["created_in_range"] == 3

    missing = api.get(f"/api/incidents/{uuid.uuid4()}", headers=headers)
    assert missing.status_code == 404


# --------------------------------------------------------------------------- #
# Status lifecycle
# --------------------------------------------------------------------------- #


def test_status_lifecycle_and_resolution_rules(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    incident = create_incident(api, headers)
    url = f"/api/incidents/{incident['id']}/status"

    # Invalid: new -> resolved / closed, and same-status no-ops.
    assert api.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "done"}).status_code == 422
    assert api.patch(url, headers=headers, json={"status": "closed"}).status_code == 422
    assert api.patch(url, headers=headers, json={"status": "new"}).status_code == 422

    opened = api.patch(url, headers=headers, json={"status": "open"})
    assert opened.status_code == 200 and opened.json()["status"] == "open"

    investigating = api.patch(url, headers=headers, json={"status": "investigating"})
    assert investigating.status_code == 200

    # Resolution requires a summary.
    assert api.patch(url, headers=headers, json={"status": "resolved"}).status_code == 422

    resolved = api.patch(
        url, headers=headers,
        json={"status": "resolved", "resolution_summary": "Credentials rotated; host patched."},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["resolved_at"] is not None
    assert resolved.json()["resolution_summary"].startswith("Credentials rotated")

    # Reopen from resolved clears resolved_at.
    reopened = api.patch(url, headers=headers, json={"status": "investigating"})
    assert reopened.status_code == 200
    assert reopened.json()["resolved_at"] is None

    api.patch(url, headers=headers, json={"status": "resolved", "resolution_summary": "Confirmed contained."})
    closed = api.patch(url, headers=headers, json={"status": "closed"})
    assert closed.status_code == 200 and closed.json()["closed_at"] is not None

    # Closed -> investigating is administrator-only.
    assert api.patch(url, headers=headers, json={"status": "investigating"}).status_code == 403
    admin_reopen = api.patch(
        url, headers=auth_header(users["administrator"]), json={"status": "investigating"}
    )
    assert admin_reopen.status_code == 200
    assert admin_reopen.json()["closed_at"] is None
    assert admin_reopen.json()["resolved_at"] is None


def test_update_incident_fields_and_severity_history(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    incident = create_incident(api, headers, severity="low")

    updated = api.put(
        f"/api/incidents/{incident['id']}", headers=headers,
        json={"title": "Updated title", "severity": "high", "protocol": "TCP"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["title"] == "Updated title"
    assert updated.json()["severity"] == "high"
    assert updated.json()["protocol"] == "tcp"

    audit = db_session.scalar(
        select(AuditLog)
        .where(AuditLog.action == "incident.updated", AuditLog.resource_id == incident["id"])
        .order_by(AuditLog.created_at.desc())
    )
    assert audit is not None and audit.details is not None
    assert audit.details["severity_from"] == "low"
    assert audit.details["severity_to"] == "high"

    # Status/assignment are not accepted on the generic update endpoint.
    rejected = api.put(
        f"/api/incidents/{incident['id']}", headers=headers, json={"status": "closed"}
    )
    assert rejected.status_code == 422


# --------------------------------------------------------------------------- #
# Alert association
# --------------------------------------------------------------------------- #


def test_alert_association_lifecycle(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    headers = auth_header(users["analyst"])
    later = make_alert(db_session, "wazuh-b2", ts=BASE_TS + timedelta(hours=2))
    earlier = make_alert(db_session, "wazuh-b1", ts=BASE_TS)
    incident = create_incident(api, headers, title="Association test")

    associated = api.post(
        f"/api/incidents/{incident['id']}/alerts", headers=headers,
        json={"alert_ids": [str(later.id), earlier.wazuh_alert_id]},
    )
    assert associated.status_code == 200, associated.text
    body = associated.json()
    assert body["alert_count"] == 2
    assert body["first_seen"].startswith("2026-12-09T10:00:00")
    assert body["last_seen"].startswith("2026-12-09T12:00:00")

    # Duplicate association is a no-op (counted in the audit details).
    duplicate = api.post(
        f"/api/incidents/{incident['id']}/alerts", headers=headers,
        json={"alert_ids": [str(later.id)]},
    )
    assert duplicate.status_code == 200
    assert duplicate.json()["alert_count"] == 2

    # Missing alerts reject the whole request without partial changes.
    missing = api.post(
        f"/api/incidents/{incident['id']}/alerts", headers=headers,
        json={"alert_ids": ["missing-alert-id"]},
    )
    assert missing.status_code == 422
    detail = api.get(f"/api/incidents/{incident['id']}", headers=headers).json()
    assert detail["alert_count"] == 2

    # Removal deletes only the association; the alert record remains.
    before_removal = db_session.scalar(select(func.count()).select_from(Alert))
    removed = api.delete(
        f"/api/incidents/{incident['id']}/alerts/{later.id}", headers=headers
    )
    assert removed.status_code == 200, removed.text
    assert removed.json()["alert_count"] == 1
    assert removed.json()["first_seen"].startswith("2026-12-09T10:00:00")
    assert removed.json()["last_seen"].startswith("2026-12-09T10:00:00")
    assert db_session.scalar(select(func.count()).select_from(Alert)) == before_removal

    again = api.delete(
        f"/api/incidents/{incident['id']}/alerts/{later.id}", headers=headers
    )
    assert again.status_code == 404


# --------------------------------------------------------------------------- #
# Assignment
# --------------------------------------------------------------------------- #


def test_assignment_rules_and_rbac(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    analyst_headers = auth_header(users["analyst"])
    incident = create_incident(api, analyst_headers)
    url = f"/api/incidents/{incident['id']}/assign"

    assigned = api.patch(
        url, headers=analyst_headers,
        json={"assigned_user_id": str(users["analyst2"].id)},
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["assigned_user"]["username"] == "phase6-analyst2"

    assert api.patch(url, headers=analyst_headers, json={"assigned_user_id": str(users["inactive"].id)}).status_code == 422
    assert api.patch(url, headers=analyst_headers, json={"assigned_user_id": str(uuid.uuid4())}).status_code == 422
    assert api.patch(url, headers=analyst_headers, json={"assigned_user_id": str(users["viewer"].id)}).status_code == 422

    # Operators are read-only for incidents (no incidents:assign).
    operator_incident = create_incident(api, analyst_headers, title="Operator assign check")
    assert (
        api.patch(
            f"/api/incidents/{operator_incident['id']}/assign",
            headers=auth_header(users["operator"]),
            json={"assigned_user_id": str(users["analyst2"].id)},
        ).status_code
        == 403
    )

    unassigned = api.patch(url, headers=analyst_headers, json={"assigned_user_id": None})
    assert unassigned.status_code == 200
    assert unassigned.json()["assigned_user_id"] is None


def test_assignable_users_endpoint(api: TestClient, users: dict[str, User]) -> None:
    response = api.get("/api/incidents/assignable-users", headers=auth_header(users["analyst"]))
    assert response.status_code == 200, response.text
    usernames = {user["username"] for user in response.json()}
    assert "phase6-analyst2" in usernames
    assert "phase6-operator" in usernames
    assert "phase6-viewer" not in usernames
    assert "phase6-inactive" not in usernames
    assert all("hashed_password" not in user for user in response.json())

    assert api.get("/api/incidents/assignable-users", headers=auth_header(users["viewer"])).status_code == 403


# --------------------------------------------------------------------------- #
# Notes and timeline
# --------------------------------------------------------------------------- #


def test_notes_append_only_and_timeline(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    analyst_headers = auth_header(users["analyst"])
    incident = create_incident(api, analyst_headers)
    notes_url = f"/api/incidents/{incident['id']}/notes"

    # Whitespace-only content is rejected; viewers cannot add notes.
    assert api.post(notes_url, headers=analyst_headers, json={"content": "   "}).status_code == 422
    assert api.post(notes_url, headers=auth_header(users["viewer"]), json={"content": "hi"}).status_code == 403

    note = api.post(
        notes_url, headers=analyst_headers,
        json={"content": "Initial triage: source is a known scanner."},
    )
    assert note.status_code == 201, note.text
    assert note.json()["author_username"] == "phase6-analyst"
    assert note.json()["author_user_id"] == str(users["analyst"].id)

    # Operators may append operational notes.
    operator_note = api.post(
        notes_url, headers=auth_header(users["operator"]),
        json={"content": "Host isolated pending analyst review."},
    )
    assert operator_note.status_code == 201
    assert operator_note.json()["author_username"] == "phase6-operator"

    notes = api.get(notes_url, headers=analyst_headers)
    assert notes.status_code == 200
    assert [n["author_username"] for n in notes.json()] == ["phase6-analyst", "phase6-operator"]

    # Append-only: no edit/delete endpoints for notes.
    assert api.put(notes_url, headers=analyst_headers, json={"content": "rewrite"}).status_code == 405
    assert api.delete(f"{notes_url}/{note.json()['id']}", headers=analyst_headers).status_code in (404, 405)

    timeline = api.get(
        f"/api/incidents/{incident['id']}/timeline", headers=analyst_headers
    )
    assert timeline.status_code == 200, timeline.text
    actions = [event["action"] for event in timeline.json()["items"]]
    assert actions[0] == "incident.created"
    assert actions.count("incident.note_added") == 2
    assert timeline.json()["items"][0]["actor_username"] == "phase6-analyst"
    # Note content is not copied into timeline/audit details.
    assert "known scanner" not in timeline.text


# --------------------------------------------------------------------------- #
# Security / RBAC
# --------------------------------------------------------------------------- #


def test_incident_security_and_rbac(api: TestClient, users: dict[str, User]) -> None:
    assert api.get("/api/incidents").status_code == 401
    assert api.get("/api/incidents/statistics").status_code == 401
    assert api.post("/api/incidents", json={"title": "x"}).status_code == 401

    viewer = auth_header(users["viewer"])
    incident = create_incident(api, auth_header(users["analyst"]))
    # Viewers can read ...
    assert api.get("/api/incidents", headers=viewer).status_code == 200
    assert api.get(f"/api/incidents/{incident['id']}", headers=viewer).status_code == 200
    # ... but cannot mutate anything.
    assert api.post("/api/incidents", headers=viewer, json={"title": "viewer made this"}).status_code == 403
    assert api.put(f"/api/incidents/{incident['id']}", headers=viewer, json={"title": "new"}).status_code == 403
    assert api.patch(f"/api/incidents/{incident['id']}/status", headers=viewer, json={"status": "open"}).status_code == 403
    assert api.post(f"/api/incidents/{incident['id']}/alerts", headers=viewer, json={"alert_ids": ["x"]}).status_code == 403
    # Operators can read but cannot update incident details.
    assert api.put(
        f"/api/incidents/{incident['id']}", headers=auth_header(users["operator"]),
        json={"title": "operator edit"},
    ).status_code == 403


def test_create_with_inactive_assignee_rejected(
    api: TestClient, users: dict[str, User]
) -> None:
    response = api.post(
        "/api/incidents", headers=auth_header(users["analyst"]),
        json={"title": "Bad assignee", "assigned_user_id": str(users["inactive"].id)},
    )
    assert response.status_code == 422
