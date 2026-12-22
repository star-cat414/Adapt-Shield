"""Phase 7 policy-engine tests: conditions, evaluator, CRUD, auto-evaluation.

Unit tests need no database; PostgreSQL tests require ``TEST_DATABASE_URL``
(database name ending in ``_test``) and run in rolled-back transactions.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models import Alert, AuditLog, Policy, ResponseAction, User
from app.models.role import Role
from app.services import wazuh_service
from app.services.alert_ingestion.ingestion_service import run_ingestion
from app.services.policy_engine.conditions import effective_conditions, protected_reason
from app.services.policy_engine.evaluator import evaluate_alert, evaluate_by_ref
from app.services.policy_engine.matcher import match_policy
from app.services.policy_engine.schemas import PolicyConditions

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
BASE_TS = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)


def make_alert_obj(**overrides: Any) -> Alert:
    values: dict[str, Any] = dict(
        wazuh_alert_id="unit-1",
        rule_id="5710",
        rule_level=12,
        rule_description="sshd brute force",
        source_ip="203.0.113.50",
        destination_ip="192.0.2.10",
        source_port=51000,
        destination_port=22,
        protocol="tcp",
        agent_name="ubuntu-agent",
        decoder_name="sshd",
        source_type="wazuh",
        alert_category=None,
        rule_groups=["sshd", "authentication_failures"],
        alert_timestamp=BASE_TS,
        raw_alert={},
    )
    values.update(overrides)
    return Alert(**values)


def fake_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "wazuh_indexer_url": "https://wazuh.example:9200",
        "wazuh_indexer_username": "indexer-user",
        "wazuh_indexer_password": "indexer-password",
        "wazuh_manager_url": "https://wazuh.example:55000",
        "wazuh_manager_username": "manager-user",
        "wazuh_manager_password": "manager-password",
    }
    values.update(overrides)
    return Settings(**values)


# --------------------------------------------------------------------------- #
# Condition schema validation (unit)
# --------------------------------------------------------------------------- #


def test_conditions_reject_unknown_keys_and_invalid_values() -> None:
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"rule": {"min_level": 9, "evil_operator": "x"}})
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"source": {"ip": "not-an-ip"}})
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"source": {"cidrs": ["999.0.0.0/24"]}})
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"rule": {"min_level": 12, "max_level": 3}})
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"threshold": {"count": 0, "window_seconds": 60}})
    with pytest.raises(ValidationError):
        PolicyConditions.model_validate({"threshold": {"count": 5, "window_seconds": 999999}})


def test_conditions_canonicalize_ips_and_protocol() -> None:
    conditions = PolicyConditions.model_validate(
        {
            "source": {"ip": "203.0.113.50", "cidrs": ["198.51.100.0/24"]},
            "protocol": "TCP",
            "rule": {"ids": ["5710", "5710"]},
        }
    )
    assert conditions.source.ip == "203.0.113.50"
    assert conditions.source.cidrs == ["198.51.100.0/24"]
    assert conditions.protocol == "tcp"
    assert conditions.rule.ids == ["5710"]


# --------------------------------------------------------------------------- #
# Matcher (unit)
# --------------------------------------------------------------------------- #


def test_matcher_end_to_end_conditions() -> None:
    alert = make_alert_obj()
    conditions = PolicyConditions.model_validate(
        {
            "rule": {"min_level": 10, "ids": ["5710"]},
            "source": {"cidrs": ["203.0.113.0/24"]},
            "destination": {"ip": "192.0.2.10"},
            "protocol": "tcp",
            "source_type": "wazuh",
            "category": "sshd",
            "threshold": {"count": 3, "window_seconds": 300},
        }
    )
    result = match_policy(conditions, alert, None, threshold_count=3)
    assert result.matched
    assert all(check.passed for check in result.checks)

    below_threshold = match_policy(conditions, alert, None, threshold_count=2)
    assert not below_threshold.matched


def test_matcher_missing_fields_fail_safely() -> None:
    alert = make_alert_obj(source_ip=None, protocol=None, source_type=None)
    conditions = PolicyConditions.model_validate(
        {"source": {"ip": "203.0.113.50"}, "protocol": "tcp", "source_type": "suricata"}
    )
    result = match_policy(conditions, alert, None, threshold_count=None)
    assert not result.matched
    details = {check.condition: check.detail for check in result.checks}
    assert "no source_ip" in details["source_ip"]
    assert "no protocol" in details["protocol"]


def test_protected_ip_rules() -> None:
    settings = fake_settings(protected_ips=["198.51.100.1"], protected_cidrs=["203.0.113.0/24"])
    assert protected_reason("127.0.0.1", settings) is not None
    assert protected_reason("0.0.0.0", settings) is not None
    assert protected_reason("224.0.0.1", settings) is not None
    assert protected_reason("255.255.255.255", settings) is not None
    assert protected_reason("fe80::1", settings) is not None
    assert protected_reason("198.51.100.1", settings) is not None
    assert protected_reason("203.0.113.9", settings) is not None
    assert protected_reason("8.8.8.8", settings) is None
    assert protected_reason(None, settings) is not None


def test_protected_config_validation_fails_fast() -> None:
    with pytest.raises(ValidationError):
        fake_settings(protected_ips=["not-an-ip"])
    with pytest.raises(ValidationError):
        fake_settings(protected_cidrs=["999.0.0.0/24"])
    settings = fake_settings(protected_ips="192.0.2.1, 198.51.100.2")
    assert settings.protected_ips == ["192.0.2.1", "198.51.100.2"]


def test_effective_conditions_fall_back_to_legacy_columns() -> None:
    policy = Policy(
        name="legacy",
        severity_threshold=9,
        max_alert_count=4,
        time_window_seconds=600,
        action_type="block_ip",
        conditions={"rule": {"ids": ["5710"]}},
    )
    effective = effective_conditions(policy)
    assert effective.rule.min_level == 9
    assert effective.threshold.count == 4
    assert effective.threshold.window_seconds == 600


# --------------------------------------------------------------------------- #
# PostgreSQL / API tests
# --------------------------------------------------------------------------- #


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
def policy_engine() -> Iterator[Engine]:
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
def db_session(policy_engine: Engine) -> Iterator[Session]:
    connection = policy_engine.connect()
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
        ("administrator", "phase7-admin", "administrator"),
        ("analyst", "phase7-analyst", "analyst"),
        ("operator", "phase7-operator", "operator"),
        ("viewer", "phase7-viewer", "viewer"),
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


def make_policy_db(db_session: Session, **overrides: Any) -> Policy:
    values: dict[str, Any] = dict(
        name="policy-1",
        severity_threshold=10,
        max_alert_count=1,
        time_window_seconds=300,
        action_type="block_ip",
        is_enabled=True,
        requires_approval=False,
        priority=100,
        version=1,
    )
    values.update(overrides)
    policy = Policy(**values)
    db_session.add(policy)
    db_session.flush()
    return policy


def make_alert_db(db_session: Session, wazuh_id: str = "pol-alert-1", **overrides: Any) -> Alert:
    alert = make_alert_obj(wazuh_alert_id=wazuh_id, **overrides)
    alert.wazuh_alert_id = wazuh_id
    db_session.add(alert)
    db_session.flush()
    return alert


def test_evaluate_recommends_block_and_is_idempotent(
    db_session: Session, users: dict[str, User]
) -> None:
    make_policy_db(db_session, name="block-bruteforce")
    alert = make_alert_db(db_session)

    first = evaluate_alert(db_session, alert, actor=users["analyst"], settings=fake_settings())
    db_session.flush()
    assert first.decision_type == "recommend_block"
    assert first.execution_status == "not_applicable"
    assert first.execution_mode == "dry_run"
    assert first.executed_at is None
    assert first.policy_id is not None

    second = evaluate_alert(db_session, alert, actor=users["analyst"], settings=fake_settings())
    assert second.id == first.id
    count = db_session.scalar(
        select(func.count()).select_from(ResponseAction).where(ResponseAction.alert_id == alert.id)
    )
    assert count == 1


def test_evaluate_requires_approval_then_approve_reject(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    # Isolate from ambient .env (Settings() reads it): approval must remain
    # unexecuted under explicit dry-run, never touching a real helper.
    api.app.dependency_overrides[get_settings] = lambda: fake_settings(
        ubuntu_firewall_enabled=True, ubuntu_firewall_dry_run=True
    )
    make_policy_db(db_session, name="approval-block", requires_approval=True)
    alert = make_alert_db(db_session, "pol-alert-approval")

    decision = evaluate_by_ref(
        db_session, alert_ref=alert.wazuh_alert_id, actor=users["analyst"], settings=fake_settings()
    )
    assert decision.decision_type == "require_approval"
    assert decision.execution_status == "pending_approval"

    # Analysts cannot approve; administrators can (still not executed).
    denied = api.patch(
        f"/api/policies/decisions/{decision.id}/approve", headers=auth_header(users["analyst"])
    )
    assert denied.status_code == 403

    approved = api.patch(
        f"/api/policies/decisions/{decision.id}/approve", headers=auth_header(users["administrator"])
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["execution_status"] == "approved"
    assert approved.json()["executed_at"] is None

    # Re-approving is a business-rule error.
    again = api.patch(
        f"/api/policies/decisions/{decision.id}/approve", headers=auth_header(users["administrator"])
    )
    assert again.status_code == 422


def test_evaluate_conflict_priority_and_exclusions(
    db_session: Session, users: dict[str, User]
) -> None:
    settings = fake_settings()
    alert = make_alert_db(db_session, "pol-conflict")

    # Same priority, conflicting actions -> NO_ACTION (never silently choose).
    make_policy_db(db_session, name="conflict-block", action_type="block_ip", priority=50)
    make_policy_db(db_session, name="conflict-ignore", action_type="ignore", priority=50)
    decision = evaluate_alert(db_session, alert, settings=settings)
    assert decision.decision_type == "no_action"
    assert decision.evaluation_details is not None
    assert decision.evaluation_details["conflict"] is not None

    # Higher priority wins deterministically.
    db_session.expire_all()
    alert2 = make_alert_db(db_session, "pol-priority")
    make_policy_db(db_session, name="low-priority-log", action_type="log_only", priority=10)
    make_policy_db(db_session, name="high-priority-block", action_type="block_ip", priority=90)
    winner = evaluate_alert(db_session, alert2, settings=settings)
    assert winner.decision_type == "recommend_block"
    assert winner.policy_id is not None

    # Excluding the source IP suppresses only that policy. Disable the
    # conflict pair first so the fall-through below is unambiguous.
    for name in ("conflict-block", "conflict-ignore"):
        conflict_policy = db_session.scalar(select(Policy).where(Policy.name == name))
        assert conflict_policy is not None
        conflict_policy.is_enabled = False
    db_session.flush()
    db_session.expire_all()
    alert3 = make_alert_db(db_session, "pol-excluded")
    decision3 = evaluate_alert(db_session, alert3, settings=settings)
    assert decision3.decision_type == "recommend_block"  # block policy has no exclusion

    excluded_policy = db_session.scalar(select(Policy).where(Policy.name == "high-priority-block"))
    assert excluded_policy is not None
    excluded_policy.excluded_source_ips = ["203.0.113.0/24"]
    db_session.flush()
    alert4 = make_alert_db(db_session, "pol-excluded-2")
    decision4 = evaluate_alert(db_session, alert4, settings=settings)
    assert decision4.decision_type == "log_only"  # falls through to low-priority log policy


def test_evaluate_protected_and_missing_source_ip_suppressed(
    db_session: Session,
) -> None:
    make_policy_db(db_session, name="protect-block")
    settings = fake_settings()

    loopback_alert = make_alert_db(db_session, "pol-loopback", source_ip="127.0.0.1")
    decision = evaluate_alert(db_session, loopback_alert, settings=settings)
    assert decision.decision_type == "ignore"
    assert "protected" in (decision.reason or "")

    missing_alert = make_alert_db(db_session, "pol-nosource", source_ip=None)
    decision2 = evaluate_alert(db_session, missing_alert, settings=settings)
    assert decision2.decision_type == "ignore"
    assert "missing or invalid" in (decision2.reason or "")


def test_evaluate_threshold_and_cooldown(
    db_session: Session,
) -> None:
    settings = fake_settings()
    make_policy_db(
        db_session, name="threshold-block", max_alert_count=3, time_window_seconds=300,
        cooldown_seconds=3600,
    )
    first = make_alert_db(db_session, "pol-thr-1", alert_timestamp=BASE_TS)
    second = make_alert_db(db_session, "pol-thr-2", alert_timestamp=BASE_TS + timedelta(seconds=10))
    third = make_alert_db(db_session, "pol-thr-3", alert_timestamp=BASE_TS + timedelta(seconds=20))

    assert evaluate_alert(db_session, first, settings=settings).decision_type == "no_action"
    assert evaluate_alert(db_session, second, settings=settings).decision_type == "no_action"
    reached = evaluate_alert(db_session, third, settings=settings)
    assert reached.decision_type == "recommend_block"

    # A later alert in the same window is suppressed by cooldown.
    fourth = make_alert_db(db_session, "pol-thr-4", alert_timestamp=BASE_TS + timedelta(seconds=30))
    cooled = evaluate_alert(db_session, fourth, settings=settings)
    assert cooled.decision_type == "no_action"
    assert cooled.evaluation_details is not None
    reasons = {e.get("reason") for e in cooled.evaluation_details["evaluations"]}
    assert "cooldown_active" in reasons


def test_policy_crud_and_rbac(api: TestClient, db_session: Session, users: dict[str, User]) -> None:
    admin = auth_header(users["administrator"])
    analyst = auth_header(users["analyst"])
    viewer = auth_header(users["viewer"])

    assert api.get("/api/policies").status_code == 401

    created = api.post(
        "/api/policies", headers=admin,
        json={
            "name": "api-policy",
            "severity_threshold": 10,
            "max_alert_count": 2,
            "time_window_seconds": 300,
            "action_type": "block_ip",
            "is_enabled": True,
            "requires_approval": True,
            "priority": 80,
            "conditions": {"rule": {"min_level": 11}, "protocol": "TCP"},
        },
    )
    assert created.status_code == 201, created.text
    policy = created.json()
    assert policy["version"] == 1
    assert policy["conditions"]["protocol"] == "tcp"

    # Duplicate name conflicts; analysts/operators can read but not manage.
    duplicate = api.post(
        "/api/policies", headers=admin,
        json={
            "name": "api-policy", "severity_threshold": 1, "max_alert_count": 1,
            "time_window_seconds": 60, "action_type": "log_only",
        },
    )
    assert duplicate.status_code == 409
    assert api.get("/api/policies", headers=analyst).status_code == 200
    assert api.get("/api/policies", headers=auth_header(users["operator"])).status_code == 200
    assert api.get("/api/policies", headers=viewer).status_code == 403
    assert api.post("/api/policies", headers=analyst, json={}).status_code == 403

    # Invalid conditions are rejected at the schema boundary.
    invalid = api.post(
        "/api/policies", headers=admin,
        json={
            "name": "bad-policy", "severity_threshold": 1, "max_alert_count": 1,
            "time_window_seconds": 60, "action_type": "log_only",
            "conditions": {"source": {"cidrs": ["999.0.0.0/24"]}},
        },
    )
    assert invalid.status_code == 422

    updated = api.put(
        f"/api/policies/{policy['id']}", headers=admin, json={"priority": 95}
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2
    assert updated.json()["priority"] == 95

    disabled = api.patch(
        f"/api/policies/{policy['id']}/status", headers=admin, json={"is_enabled": False}
    )
    assert disabled.json()["is_enabled"] is False

    # Soft delete keeps the row (disabled) and records history.
    deleted = api.delete(f"/api/policies/{policy['id']}", headers=admin)
    assert deleted.status_code == 200
    assert deleted.json()["is_enabled"] is False
    assert db_session.scalar(select(func.count()).select_from(Policy).where(Policy.id == policy["id"])) == 1

    history = api.get(f"/api/policies/{policy['id']}/history", headers=analyst)
    assert history.status_code == 200
    actions = [item["action"] for item in history.json()["items"]]
    assert "policy.created" in actions
    assert "policy.disabled" in actions
    assert "policy.deleted" in actions


def test_evaluate_api_and_evaluations_listing(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    make_policy_db(db_session, name="eval-api-block")
    alert = make_alert_db(db_session, "pol-api-1")
    headers = auth_header(users["analyst"])

    response = api.post(
        "/api/policies/evaluate", headers=headers, json={"alert_id": alert.wazuh_alert_id}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision_type"] == "recommend_block"
    assert body["execution_mode"] == "dry_run"
    assert body["explanation"]["evaluations"]

    listing = api.get("/api/policies/evaluations", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["total"] >= 1

    detail = api.get(f"/api/policies/evaluations/{body['decision_id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["decision_id"] == body["decision_id"]

    missing = api.post(
        "/api/policies/evaluate", headers=headers, json={"alert_id": "does-not-exist"}
    )
    assert missing.status_code == 404
    assert api.post("/api/policies/evaluate", json={"alert_id": "x"}).status_code == 401
    assert (
        api.post(
            "/api/policies/evaluate", headers=auth_header(users["viewer"]),
            json={"alert_id": alert.wazuh_alert_id},
        ).status_code
        == 403
    )


class _PagingIndexer:
    def __init__(self, hits: list[dict[str, Any]]) -> None:
        self.hits = hits

    def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
        limit = int(kwargs.get("limit", 100))
        offset = int(kwargs.get("offset", 0))
        return len(self.hits), self.hits[offset : offset + limit]


def _ingest_hit(alert_id: str) -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-pol",
        "_source": {
            "@timestamp": "2026-12-09T10:11:12.123Z",
            "id": alert_id,
            "rule": {"id": "5710", "level": 12, "description": "brute force", "groups": ["sshd"]},
            "agent": {"id": "001", "name": "ubuntu-agent"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "sshd"},
            "data": {"srcip": "203.0.113.50", "dstip": "192.0.2.10", "srcport": 51000, "dstport": 22, "protocol": "tcp"},
        },
    }


def test_auto_evaluation_on_ingestion(
    db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    make_policy_db(db_session, name="auto-block")
    settings = fake_settings(policy_auto_evaluation_enabled=True)
    monkeypatch.setattr(wazuh_service, "get_settings", lambda: settings)
    from app.services.alert_ingestion import ingestion_service

    monkeypatch.setattr(ingestion_service, "get_settings", lambda: settings)

    stats = run_ingestion(
        db_session,
        indexer_client=_PagingIndexer([_ingest_hit("auto-1")]),  # type: ignore[arg-type]
        settings=settings,
        trigger="manual",
    )
    assert stats.inserted == 1
    db_session.expire_all()
    decisions = db_session.scalars(
        select(ResponseAction).where(ResponseAction.action_type == "policy_evaluation")
    ).all()
    assert len(decisions) == 1
    assert decisions[0].decision_type == "recommend_block"

    # With auto-evaluation disabled no new decision is recorded.
    disabled_settings = fake_settings(policy_auto_evaluation_enabled=False)
    run_ingestion(
        db_session,
        indexer_client=_PagingIndexer([_ingest_hit("auto-2")]),  # type: ignore[arg-type]
        settings=disabled_settings,
        trigger="manual",
    )
    db_session.expire_all()
    count_after_disabled = db_session.scalar(
        select(func.count())
        .select_from(ResponseAction)
        .where(ResponseAction.action_type == "policy_evaluation")
    )
    assert count_after_disabled == 1


def test_invalid_stored_conditions_do_not_break_evaluation(
    db_session: Session, users: dict[str, User]
) -> None:
    bad = make_policy_db(db_session, name="bad-stored", conditions={"rule": {"min_level": 999}})
    good = make_policy_db(db_session, name="good-log", action_type="log_only", priority=1)
    assert bad.id and good.id
    alert = make_alert_db(db_session, "pol-badstored")
    decision = evaluate_alert(db_session, alert, settings=fake_settings())
    assert decision.decision_type == "log_only"
    assert decision.evaluation_details is not None
    reasons = {e.get("reason") for e in decision.evaluation_details["evaluations"]}
    assert "invalid_stored_conditions" in reasons
    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "policy.evaluated")
    ).all()
    assert audits
