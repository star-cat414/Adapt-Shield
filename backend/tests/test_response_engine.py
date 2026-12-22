"""Phase 9 automated-response engine tests (mocked firewall, no live changes)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.routes.firewall import get_firewall_client
from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.ubuntu_firewall.exceptions import FirewallError, FirewallErrorCategory
from app.integrations.ubuntu_firewall.schemas import HelperResult, UfwRule
from app.main import app
from app.models import Alert, AuditLog, BlockedIP, Policy, ResponseAction, User
from app.models.role import Role
from app.services import firewall_service, wazuh_service
from app.services.alert_ingestion import ingestion_service
from app.services.alert_ingestion.ingestion_service import run_ingestion
from app.services.policy_engine.evaluator import evaluate_by_ref
from app.services.response_engine import engine as response_engine
from app.services.response_engine.config_store import get_config, set_mode

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
BASE_TS = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)
REASON = "Repeated brute force attempts from this source"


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
def response_engine_db() -> Iterator[Engine]:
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
def db_session(response_engine_db: Engine) -> Iterator[Session]:
    connection = response_engine_db.connect()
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
        ("administrator", "phase9-admin", "administrator"),
        ("analyst", "phase9-analyst", "analyst"),
        ("operator", "phase9-operator", "operator"),
        ("viewer", "phase9-viewer", "viewer"),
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


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    key = tmp_path / "id_ed25519"
    key.write_text("fake-key", encoding="utf-8")
    known = tmp_path / "known_hosts"
    known.write_text("fake-hosts", encoding="utf-8")
    values: dict[str, Any] = {
        "ubuntu_ssh_host": "ubuntu.example",
        "ubuntu_ssh_username": "ir-firewall",
        "ubuntu_ssh_private_key_path": str(key),
        "ubuntu_ssh_known_hosts_file": str(known),
        "ubuntu_firewall_enabled": True,
        "ubuntu_firewall_dry_run": False,
        "policy_auto_evaluation_enabled": True,
    }
    values.update(overrides)
    return Settings(**values)


class FakeFirewallClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []
        self.rules: list[UfwRule] = []
        self.verify_blocked_ok = True
        self.verify_unblocked_ok = True
        self.fail_with: BaseException | None = None

    def status(self) -> tuple[HelperResult, list[UfwRule], bool]:
        self.calls.append(("status", None))
        return HelperResult(True, "status", None, "Status: active", None, False, 0), list(self.rules), True

    def block(self, ip: str) -> HelperResult:
        self.calls.append(("block", ip))
        if self.fail_with is not None:
            raise self.fail_with
        self.rules.append(UfwRule(1, "Anywhere", "DENY IN", ip, "ir-ufw-helper", "rule"))
        return HelperResult(True, "block", ip, "blocked", None, False, 0)

    def unblock(self, ip: str) -> HelperResult:
        self.calls.append(("unblock", ip))
        if self.fail_with is not None:
            raise self.fail_with
        self.rules = [rule for rule in self.rules if rule.from_text != ip]
        return HelperResult(True, "unblock", ip, "unblocked", None, False, 0)

    def verify_blocked(self, ip: str) -> bool:
        self.calls.append(("verify_blocked", ip))
        return self.verify_blocked_ok

    def verify_unblocked(self, ip: str) -> bool:
        self.calls.append(("verify_unblocked", ip))
        return self.verify_unblocked_ok


@pytest.fixture()
def fake_client() -> FakeFirewallClient:
    return FakeFirewallClient()


def make_alert_db(db_session: Session, wazuh_id: str, **overrides: Any) -> Alert:
    values: dict[str, Any] = dict(
        wazuh_alert_id=wazuh_id,
        rule_id="5710",
        rule_level=12,
        rule_description="sshd brute force",
        source_ip="203.0.113.66",
        destination_ip="192.0.2.10",
        source_port=51000,
        destination_port=22,
        protocol="tcp",
        agent_name="ubuntu-agent",
        alert_timestamp=BASE_TS,
        raw_alert={"id": wazuh_id},
    )
    values.update(overrides)
    alert = Alert(**values)
    db_session.add(alert)
    db_session.flush()
    return alert


def make_policy_db(db_session: Session, **overrides: Any) -> Policy:
    values: dict[str, Any] = dict(
        name="resp-policy",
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


def evaluate_and_apply(
    db_session: Session,
    alert_ref: str,
    *,
    settings: Settings,
    client: FakeFirewallClient,
    actor: User | None = None,
) -> ResponseAction:
    row = evaluate_by_ref(
        db_session, alert_ref=alert_ref, actor=actor, settings=settings, trigger="api"
    )
    return response_engine.apply_decision(
        db_session, row, settings=settings, actor=actor, firewall_client=client  # type: ignore[arg-type]
    )


# --------------------------------------------------------------------------- #
# Mode behaviour
# --------------------------------------------------------------------------- #


def test_default_mode_is_dry_run_and_executes_nothing(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    assert get_config(db_session).mode == "dry_run"
    make_policy_db(db_session)
    alert = make_alert_db(db_session, "resp-dry-1")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client, actor=users["analyst"])  # type: ignore[arg-type]
    assert row.decision_type == "recommend_block"
    assert row.execution_status == "not_applicable"
    assert row.evaluation_details is not None
    assert row.evaluation_details["response_mode"] == "dry_run"
    assert row.evaluation_details.get("simulated") is True
    assert fake_client.calls == []
    assert db_session.scalar(select(func.count()).select_from(BlockedIP)) == 0


def test_auto_block_executes_verifies_and_expires(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    db_session.flush()
    assert get_config(db_session).mode == "auto_block"

    make_policy_db(db_session, name="auto-block-policy", block_duration_seconds=600)
    alert = make_alert_db(db_session, "resp-auto-1")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.decision_type == "recommend_block"
    assert row.execution_status == "succeeded"
    assert row.executed_at is not None
    assert row.expires_at is not None
    assert ("block", "203.0.113.66") in fake_client.calls

    db_session.expire_all()
    blocked = db_session.scalar(select(BlockedIP).where(BlockedIP.ip_address == "203.0.113.66"))
    assert blocked is not None and blocked.status == "active"
    assert blocked.expires_at is not None and blocked.expires_at > datetime.now(UTC)

    # Re-applying the same decision is a no-op (still one helper block call).
    again = response_engine.apply_decision(
        db_session, row, settings=settings, firewall_client=fake_client  # type: ignore[arg-type]
    )
    assert again.id == row.id
    assert fake_client.calls.count(("block", "203.0.113.66")) == 1


def test_auto_block_suppressed_when_env_dry_run(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path, ubuntu_firewall_dry_run=True)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="auto-suppressed")
    alert = make_alert_db(db_session, "resp-suppressed")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.execution_status == "not_applicable"
    assert row.evaluation_details is not None
    assert "dry-run" in str(row.evaluation_details.get("execution_suppressed"))
    assert fake_client.calls == []


def test_auto_block_respects_policy_requires_approval(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="auto-needs-approval", requires_approval=True)
    alert = make_alert_db(db_session, "resp-approval-policy")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.decision_type == "require_approval"
    assert row.execution_status == "pending_approval"
    assert fake_client.calls == []

    approved = response_engine.approve_decision(
        db_session, row.id, actor=users["operator"], settings=settings,
        firewall_client=fake_client,  # type: ignore[arg-type]
    )
    assert approved.execution_status == "succeeded"
    assert approved.approved_by_id == users["operator"].id
    assert approved.approved_at is not None
    assert ("block", "203.0.113.66") in fake_client.calls


def test_approval_mode_converts_recommendation_and_reject(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="approval_required", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="approval-mode-policy", requires_approval=False)
    alert = make_alert_db(db_session, "resp-approval-mode")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.decision_type == "require_approval"
    assert row.execution_status == "pending_approval"
    assert fake_client.calls == []

    rejected = response_engine.reject_decision(
        db_session, row.id, actor=users["operator"], ip_address=None
    )
    assert rejected.execution_status == "rejected"
    assert fake_client.calls == []
    assert db_session.scalar(select(func.count()).select_from(BlockedIP)) == 0


def test_low_severity_and_threshold_not_reached_do_not_execute(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="threshold-policy", max_alert_count=5)
    alert = make_alert_db(db_session, "resp-threshold")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.decision_type == "no_action"
    assert fake_client.calls == []

    scan = make_alert_db(
        db_session, "resp-single-scan", rule_id="100200", rule_level=3,
        rule_description="Nmap scan detected", alert_timestamp=BASE_TS + timedelta(minutes=1),
    )
    scan_row = evaluate_and_apply(db_session, scan.wazuh_alert_id, settings=settings, client=fake_client)
    assert scan_row.decision_type == "no_action"
    assert fake_client.calls == []


def test_auto_block_verification_failure_records_failure(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    fake_client.verify_blocked_ok = False
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="verify-fail-policy")
    alert = make_alert_db(db_session, "resp-verifyfail")

    row = evaluate_and_apply(db_session, alert.wazuh_alert_id, settings=settings, client=fake_client)
    assert row.execution_status == "failed"
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(BlockedIP)) == 0


# --------------------------------------------------------------------------- #
# Expiration
# --------------------------------------------------------------------------- #


def test_expiration_sweep_success_backoff_and_retry(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    expired = BlockedIP(
        ip_address="203.0.113.66", reason=REASON, source="manual", status="active",
        blocked_at=datetime.now(UTC) - timedelta(hours=1),
        expires_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    future = BlockedIP(
        ip_address="203.0.113.99", reason=REASON, source="manual", status="active",
        blocked_at=BASE_TS, expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    db_session.add_all([expired, future])
    db_session.flush()
    fake_client.rules.append(UfwRule(1, "Anywhere", "DENY IN", "203.0.113.66", "ir-ufw-helper", "rule"))
    fake_client.verify_unblocked_ok = False

    first = response_engine.expire_blocks(db_session, fake_client, settings=settings)  # type: ignore[arg-type]
    assert first["failed"] == 1
    db_session.expire_all()
    db_session.refresh(expired)
    assert expired.status == "active"  # retained for retry, never faked as unblocked

    # Immediate retry is backed off (recent failure within 5 minutes).
    second = response_engine.expire_blocks(db_session, fake_client, settings=settings)  # type: ignore[arg-type]
    assert second["processed"] == 0 and second["skipped_backoff"] == 1

    # Backdate the failed attempt and let verification pass: retry succeeds.
    failed_action = db_session.scalar(
        select(ResponseAction).where(
            ResponseAction.action_type == "unblock_ip",
            ResponseAction.execution_status == "failed",
        )
    )
    assert failed_action is not None
    failed_action.created_at = datetime.now(UTC) - timedelta(minutes=10)
    fake_client.verify_unblocked_ok = True
    db_session.flush()

    third = response_engine.expire_blocks(db_session, fake_client, settings=settings)  # type: ignore[arg-type]
    assert third["succeeded"] == 1
    db_session.expire_all()
    db_session.refresh(expired)
    db_session.refresh(future)
    assert expired.status == "unblocked"
    assert future.status == "active"


# --------------------------------------------------------------------------- #
# API / RBAC / config
# --------------------------------------------------------------------------- #


@pytest.fixture()
def api(
    db_session: Session, tmp_path: Path, fake_client: FakeFirewallClient, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    settings = make_settings(tmp_path)

    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_firewall_client] = lambda: fake_client
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_response_config_api_and_mode_switching(
    api: TestClient, users: dict[str, User]
) -> None:
    admin = auth_header(users["administrator"])
    analyst = auth_header(users["analyst"])

    config = api.get("/api/response/config", headers=auth_header(users["viewer"]))
    assert config.status_code == 200
    assert config.json()["mode"] == "dry_run"

    # Only administrators may change modes / enable AUTO_BLOCK.
    assert api.patch("/api/response/config", headers=analyst, json={"mode": "auto_block"}).status_code == 403
    assert api.post("/api/response/enable-auto-block", headers=analyst).status_code == 403

    enabled = api.post("/api/response/enable-auto-block", headers=admin)
    assert enabled.status_code == 200
    assert enabled.json()["mode"] == "auto_block"
    assert enabled.json()["auto_block_enabled"] is True

    disabled = api.post("/api/response/disable-auto-block", headers=admin)
    assert disabled.status_code == 200
    assert disabled.json()["mode"] == "dry_run"

    status = api.get("/api/response/status", headers=admin)
    assert status.status_code == 200
    assert status.json()["mode"] == "dry_run"
    assert status.json()["pending_approvals"] == 0


def test_response_approve_api_rbac(
    api: TestClient, db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="approval_required", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="api-approval-policy")
    alert = make_alert_db(db_session, "resp-api-approval")
    row = evaluate_and_apply(
        db_session, alert.wazuh_alert_id, settings=settings, client=fake_client
    )
    assert row.execution_status == "pending_approval"

    assert api.post(f"/api/response/actions/{row.id}/approve", headers=auth_header(users["viewer"])).status_code == 403
    assert api.post(f"/api/response/actions/{row.id}/approve", headers=auth_header(users["analyst"])).status_code == 403

    approved = api.post(
        f"/api/response/actions/{row.id}/approve", headers=auth_header(users["operator"])
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["execution_status"] == "succeeded"
    assert ("block", "203.0.113.66") in fake_client.calls

    listing = api.get("/api/response/actions", headers=auth_header(users["viewer"]))
    assert listing.status_code == 200
    assert listing.json()["total"] >= 2  # decision + executed block action


def test_retry_unblock_endpoint(
    api: TestClient, db_session: Session, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    expired = BlockedIP(
        ip_address="203.0.113.66", reason=REASON, source="manual", status="active",
        blocked_at=datetime.now(UTC) - timedelta(hours=1),
        expires_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    db_session.add(expired)
    db_session.flush()
    block_action = ResponseAction(
        action_type="block_ip", target_ip="203.0.113.66", execution_status="succeeded",
        execution_mode="manual", requested_by=users["administrator"].id,
        result="blocked", expires_at=BASE_TS,
    )
    db_session.add(block_action)
    db_session.flush()
    fake_client.rules.append(UfwRule(1, "Anywhere", "DENY IN", "203.0.113.66", "ir-ufw-helper", "rule"))

    result = api.post(
        f"/api/response/actions/{block_action.id}/retry-unblock",
        headers=auth_header(users["operator"]),
    )
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "unblocked"
    db_session.expire_all()
    db_session.refresh(expired)
    assert expired.status == "unblocked"


class _PagingIndexer:
    def __init__(self, hits: list[dict[str, Any]]) -> None:
        self.hits = hits

    def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
        limit = int(kwargs.get("limit", 100))
        offset = int(kwargs.get("offset", 0))
        return len(self.hits), self.hits[offset : offset + limit]


def test_ingestion_auto_evaluation_applies_mode(
    db_session: Session,
    tmp_path: Path,
    users: dict[str, User],
    fake_client: FakeFirewallClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = make_settings(tmp_path)
    set_mode(db_session, mode="auto_block", actor=users["administrator"], ip_address=None)
    make_policy_db(db_session, name="ingest-auto-policy")
    monkeypatch.setattr(wazuh_service, "get_settings", lambda: settings)
    monkeypatch.setattr(ingestion_service, "get_settings", lambda: settings)
    monkeypatch.setattr(
        ingestion_service.UbuntuFirewallClient,
        "from_settings",
        classmethod(lambda cls, _settings: fake_client),
    )

    hit = {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-auto",
        "_source": {
            "@timestamp": "2026-12-09T10:11:12.123Z",
            "id": "auto-ingest-1",
            "rule": {"id": "5710", "level": 12, "description": "brute force", "groups": ["sshd"]},
            "agent": {"id": "001", "name": "ubuntu-agent"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "sshd"},
            "data": {"srcip": "203.0.113.66", "dstip": "192.0.2.10", "srcport": 51000, "dstport": 22, "protocol": "tcp"},
        },
    }
    stats = run_ingestion(
        db_session, indexer_client=_PagingIndexer([hit]), settings=settings, trigger="manual"  # type: ignore[arg-type]
    )
    assert stats.inserted == 1
    db_session.expire_all()
    decision = db_session.scalar(
        select(ResponseAction).where(ResponseAction.action_type == "policy_evaluation")
    )
    assert decision is not None and decision.execution_status == "succeeded"
    blocked = db_session.scalar(select(BlockedIP).where(BlockedIP.ip_address == "203.0.113.66"))
    assert blocked is not None and blocked.status == "active"
    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "response.executed")
    ).all()
    assert audits
