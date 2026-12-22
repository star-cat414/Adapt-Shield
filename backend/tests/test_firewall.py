"""Phase 8 Ubuntu SSH firewall tests.

All SSH/helper behaviour is faked. No live Ubuntu server is contacted and no
real firewall change is ever made by this suite.
"""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import paramiko
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.routes.firewall import get_firewall_client
from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.ubuntu_firewall.exceptions import FirewallError, FirewallErrorCategory
from app.integrations.ubuntu_firewall.firewall_client import (
    UbuntuFirewallClient,
    find_project_deny_rule,
    parse_rules,
)
from app.integrations.ubuntu_firewall.schemas import HelperResult, UfwRule
from app.integrations.ubuntu_firewall.ssh_client import HELPER_COMMAND, UbuntuSSHClient
from app.main import app
from app.models import AuditLog, BlockedIP, ResponseAction, User
from app.models.role import Role
from app.services import firewall_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
REASON = "Live incident response for brute force attempts"


# --------------------------------------------------------------------------- #
# Fake paramiko SSH stack
# --------------------------------------------------------------------------- #


class FakeHelperState:
    def __init__(self) -> None:
        self.deny_ips: set[str] = set()
        self.dry_run = False
        self.connect_error: BaseException | None = None
        self.command_timeout = False
        self.calls: list[dict[str, Any]] = []
        self.commands: list[str] = []
        self.connect_kwargs: dict[str, Any] = {}
        self.policy_types: list[str] = []
        self.current_payload: dict[str, Any] | None = None


class _FakeChannel:
    def __init__(self, state: FakeHelperState) -> None:
        self._state = state

    def shutdown_write(self) -> None:
        pass

    def recv_exit_status(self) -> int:
        if self._state.command_timeout:
            raise socket.timeout("timed out")
        return 0


class _FakeStdin:
    def __init__(self, state: FakeHelperState) -> None:
        self._state = state
        self.channel = _FakeChannel(state)
        self._buffer = ""

    def write(self, text: str) -> None:
        self._buffer += text

    def flush(self) -> None:
        try:
            self._state.current_payload = json.loads(self._buffer)
        except Exception:
            self._state.current_payload = None


class _FakeStream:
    def __init__(self, state: FakeHelperState, kind: str) -> None:
        self._state = state
        self.channel = _FakeChannel(state)
        self._kind = kind

    def _status_text(self) -> str:
        lines = ["Status: active", "", "     To                         Action      From", "     --                         ------      ----"]
        number = 1
        for ip in sorted(self._state.deny_ips):
            lines.append(f"[{number:2d}] Anywhere                   DENY IN     {ip}             # ir-ufw-helper")
            number += 1
        return "\n".join(lines)

    def read(self) -> bytes:
        if self._kind == "stderr":
            return b""
        payload = self._state.current_payload or {}
        action = payload.get("action", "unknown")
        ip = payload.get("ip")
        self._state.calls.append(dict(payload))
        if action == "status":
            body = {
                "success": True, "action": "status", "ip": None,
                "message": self._status_text(), "error": None,
                "dry_run": self._state.dry_run,
            }
        elif action == "block":
            if self._state.dry_run:
                body = {"success": True, "action": "block", "ip": ip, "message": "DRY_RUN", "error": None, "dry_run": True}
            else:
                self._state.deny_ips.add(str(ip))
                body = {"success": True, "action": "block", "ip": ip, "message": "blocked", "error": None, "dry_run": False}
        elif action == "unblock":
            if self._state.dry_run:
                body = {"success": True, "action": "unblock", "ip": ip, "message": "DRY_RUN", "error": None, "dry_run": True}
            else:
                self._state.deny_ips.discard(str(ip))
                body = {"success": True, "action": "unblock", "ip": ip, "message": "unblocked", "error": None, "dry_run": False}
        else:
            body = {"success": False, "action": "unknown", "ip": None, "message": "bad", "error": "invalid_action", "dry_run": False}
        return json.dumps(body).encode()


class FakeSSHClient:
    def __init__(self, state: FakeHelperState) -> None:
        self._state = state

    def load_host_keys(self, path: str) -> None:
        self._state.connect_kwargs["known_hosts"] = path

    def set_missing_host_key_policy(self, policy: Any) -> None:
        self._state.policy_types.append(type(policy).__name__)

    def connect(self, **kwargs: Any) -> None:
        self._state.connect_kwargs.update(kwargs)
        if self._state.connect_error is not None:
            raise self._state.connect_error

    def exec_command(self, command: str, timeout: float | None = None) -> tuple[Any, Any, Any]:
        self._state.commands.append(command)
        stdin = _FakeStdin(self._state)
        return stdin, _FakeStream(self._state, "stdout"), _FakeStream(self._state, "stderr")

    def close(self) -> None:
        pass


def fake_ssh_client(state: FakeHelperState) -> UbuntuSSHClient:
    return UbuntuSSHClient(
        host="ubuntu.example",
        port=22,
        username="ir-firewall",
        private_key_path="unused-key",
        known_hosts_file="unused-known-hosts",
        connect_timeout=5,
        command_timeout=5,
        client_factory=lambda: FakeSSHClient(state),
    )


def fake_firewall_client(state: FakeHelperState) -> UbuntuFirewallClient:
    return UbuntuFirewallClient(lambda: fake_ssh_client(state))


# --------------------------------------------------------------------------- #
# SSH / helper client unit tests
# --------------------------------------------------------------------------- #


def test_status_parsing_and_remote_command_safety() -> None:
    state = FakeHelperState()
    state.deny_ips.add("203.0.113.66")
    client = fake_firewall_client(state)

    result, rules, active = client.status()

    assert result.success is True
    assert active is True
    assert state.commands == [HELPER_COMMAND]
    assert "203.0.113.66; rm" not in state.commands[0]
    assert state.connect_kwargs["allow_agent"] is False
    assert state.connect_kwargs["look_for_keys"] is False
    # Password auth is only used when UBUNTU_SSH_PASSWORD is configured;
    # test settings leave it unset, so key auth is selected with no password.
    assert state.connect_kwargs.get("password") is None
    assert state.connect_kwargs.get("key_filename")
    assert state.policy_types == ["RejectPolicy"]
    assert find_project_deny_rule(rules, "203.0.113.66") is not None
    assert find_project_deny_rule(rules, "198.51.100.1") is None


def test_parse_rules_handles_comments() -> None:
    text = "Status: active\n[ 1] Anywhere DENY IN 203.0.113.66 # ir-ufw-helper\n[ 2] 22/tcp ALLOW IN 192.168.1.0/24"
    rules = parse_rules(text)
    assert rules[0].number == 1 and rules[0].action == "DENY IN" and rules[0].comment == "ir-ufw-helper"
    assert rules[1].from_text == "192.168.1.0/24"


@pytest.mark.parametrize(
    "error,category",
    [
        (paramiko.BadHostKeyException("ubuntu.example", None, "mismatch"), FirewallErrorCategory.HOST_KEY_MISMATCH),
        (paramiko.AuthenticationException("denied"), FirewallErrorCategory.AUTHENTICATION_FAILED),
        (socket.timeout("timed out"), FirewallErrorCategory.TIMEOUT),
        (socket.gaierror("no host"), FirewallErrorCategory.DNS_ERROR),
        (ConnectionRefusedError("refused"), FirewallErrorCategory.CONNECTION_REFUSED),
    ],
)
def test_ssh_connect_failure_categories(error: BaseException, category: FirewallErrorCategory) -> None:
    state = FakeHelperState()
    state.connect_error = error
    client = fake_ssh_client(state)
    with pytest.raises(FirewallError) as raised:
        client.connect()
    assert raised.value.category is category


def test_ssh_command_timeout() -> None:
    state = FakeHelperState()
    state.command_timeout = True
    client = fake_ssh_client(state)
    with pytest.raises(FirewallError) as raised:
        with client:
            client.run_helper({"action": "status"})
    assert raised.value.category is FirewallErrorCategory.TIMEOUT


def test_helper_block_dry_run_is_not_verified_success() -> None:
    state = FakeHelperState()
    state.dry_run = True
    client = fake_firewall_client(state)
    with pytest.raises(FirewallError) as raised:
        client.block("203.0.113.66")
    assert raised.value.category is FirewallErrorCategory.VERIFICATION_FAILED
    assert "203.0.113.66" not in state.deny_ips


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
def firewall_engine() -> Iterator[Engine]:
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
def db_session(firewall_engine: Engine) -> Iterator[Session]:
    connection = firewall_engine.connect()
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
        ("administrator", "phase8-admin", "administrator"),
        ("analyst", "phase8-analyst", "analyst"),
        ("operator", "phase8-operator", "operator"),
        ("viewer", "phase8-viewer", "viewer"),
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
        "ubuntu_firewall_dry_run": True,
    }
    values.update(overrides)
    return Settings(**values)


class FakeFirewallClient:
    """Firewall-client fake at the service boundary (no SSH)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []
        self.rules: list[UfwRule] = []
        self.verify_blocked_ok = True
        self.verify_unblocked_ok = True
        self.helper_dry_run = False
        self.fail_with: BaseException | None = None

    def status(self) -> tuple[HelperResult, list[UfwRule], bool]:
        self.calls.append(("status", None))
        if self.fail_with is not None:
            raise self.fail_with
        return (
            HelperResult(True, "status", None, "Status: active", None, self.helper_dry_run, 0),
            list(self.rules),
            True,
        )

    def block(self, ip: str) -> HelperResult:
        self.calls.append(("block", ip))
        if self.fail_with is not None:
            raise self.fail_with
        if self.helper_dry_run:
            raise FirewallError(
                "helper dry-run",
                category=FirewallErrorCategory.VERIFICATION_FAILED,
            )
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


def make_api(
    db_session: Session, settings: Settings, fake_client: FakeFirewallClient
) -> Iterator[TestClient]:
    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_firewall_client] = lambda: fake_client
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture()
def api(db_session: Session, tmp_path: Path, fake_client: FakeFirewallClient) -> Iterator[TestClient]:
    yield from make_api(db_session, make_settings(tmp_path), fake_client)


def test_dry_run_block_makes_no_helper_call(
    api: TestClient, db_session: Session, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    response = api.post(
        "/api/firewall/block", headers=auth_header(users["operator"]),
        json={"ip": "203.0.113.66", "reason": REASON},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["dry_run"] is True
    assert body["executed"] is False
    assert body["status"] == "simulated"
    assert fake_client.calls == []
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(BlockedIP)) == 0
    action = db_session.get(ResponseAction, body["action_id"])
    assert action is not None and action.execution_status == "skipped"


def test_actual_block_unblock_cycle_and_idempotency(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path, ubuntu_firewall_dry_run=False)
    actor = users["administrator"]

    blocked = firewall_service.block_ip(
        db_session, fake_client, actor=actor, ip="203.0.113.66", reason=REASON, settings=settings  # type: ignore[arg-type]
    )
    db_session.commit()
    assert blocked.executed is True and blocked.verified is True and blocked.status == "blocked"
    db_session.expire_all()
    record = db_session.scalar(select(BlockedIP).where(BlockedIP.ip_address == "203.0.113.66"))
    assert record is not None and record.status == "active"

    # Duplicate block is idempotent and does not call the helper again.
    calls_before = list(fake_client.calls)
    duplicate = firewall_service.block_ip(
        db_session, fake_client, actor=actor, ip="203.0.113.66", reason=REASON, settings=settings  # type: ignore[arg-type]
    )
    db_session.commit()
    assert duplicate.status == "already_blocked"
    assert ("block", "203.0.113.66") not in fake_client.calls[len(calls_before):]

    unblocked = firewall_service.unblock_ip(
        db_session, fake_client, actor=actor, ip="203.0.113.66", reason=REASON, settings=settings  # type: ignore[arg-type]
    )
    db_session.commit()
    assert unblocked.status == "unblocked" and unblocked.executed is True
    db_session.expire_all()
    db_session.refresh(record)
    assert record.status == "unblocked" and record.unblocked_at is not None

    # Idempotent unblock with no active record still verifies via the helper.
    again = firewall_service.unblock_ip(
        db_session, fake_client, actor=actor, ip="203.0.113.66", reason=REASON, settings=settings  # type: ignore[arg-type]
    )
    db_session.commit()
    assert again.status == "already_unblocked"

    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action.like("firewall.%"))
    ).all()
    actions = {row.action for row in audits}
    assert {"firewall.block_succeeded", "firewall.unblock_succeeded"} <= actions


def test_verification_failure_is_not_success(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    fake_client.verify_blocked_ok = False
    settings = make_settings(tmp_path, ubuntu_firewall_dry_run=False)
    with pytest.raises(FirewallError) as raised:
        firewall_service.block_ip(
            db_session, fake_client, actor=users["administrator"],
            ip="203.0.113.77", reason=REASON, settings=settings,  # type: ignore[arg-type]
        )
    assert raised.value.category is FirewallErrorCategory.VERIFICATION_FAILED
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(BlockedIP)) == 0
    action = db_session.scalar(select(ResponseAction).where(ResponseAction.action_type == "block_ip"))
    assert action is not None and action.execution_status == "failed"


def test_protected_and_invalid_targets_rejected_without_helper_call(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(
        tmp_path, ubuntu_firewall_dry_run=False, protected_cidrs=["198.51.100.0/24"]
    )
    actor = users["administrator"]
    for target in ("127.0.0.1", "198.51.100.9"):
        with pytest.raises(BusinessRuleError):
            firewall_service.block_ip(
                db_session, fake_client, actor=actor, ip=target, reason=REASON, settings=settings  # type: ignore[arg-type]
            )
    with pytest.raises(BusinessRuleError):
        firewall_service.block_ip(
            db_session, fake_client, actor=actor, ip="203.0.113.5; rm -rf /", reason=REASON, settings=settings  # type: ignore[arg-type]
        )
    assert fake_client.calls == []
    denied = db_session.scalars(
        select(AuditLog).where(AuditLog.action == "firewall.block_denied")
    ).all()
    assert len(denied) == 3


def test_disabled_integration_blocks_operations(
    db_session: Session, tmp_path: Path, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    settings = make_settings(tmp_path, ubuntu_firewall_enabled=False)
    with pytest.raises(FirewallError) as raised:
        firewall_service.block_ip(
            db_session, fake_client, actor=users["administrator"],
            ip="203.0.113.66", reason=REASON, settings=settings,  # type: ignore[arg-type]
        )
    assert raised.value.category is FirewallErrorCategory.DISABLED
    assert fake_client.calls == []

    health = firewall_service.get_health(fake_client, settings)
    assert health.enabled is False and health.reachable is False


def test_firewall_api_rbac_and_listing(
    api: TestClient, db_session: Session, users: dict[str, User], fake_client: FakeFirewallClient
) -> None:
    assert api.get("/api/firewall/health").status_code == 401

    viewer = auth_header(users["viewer"])
    assert api.get("/api/firewall/health", headers=viewer).status_code == 200
    assert api.get("/api/firewall/blocked-ips", headers=viewer).status_code == 200

    # Analyst is read-only for firewall execution.
    analyst = auth_header(users["analyst"])
    assert api.get("/api/firewall/status", headers=analyst).status_code == 200
    denied = api.post(
        "/api/firewall/block", headers=analyst, json={"ip": "203.0.113.66", "reason": REASON}
    )
    assert denied.status_code == 403

    # Schema-level IP validation.
    invalid = api.post(
        "/api/firewall/block", headers=auth_header(users["operator"]),
        json={"ip": "not-an-ip", "reason": REASON},
    )
    assert invalid.status_code == 422
    short_reason = api.post(
        "/api/firewall/block", headers=auth_header(users["operator"]),
        json={"ip": "203.0.113.66", "reason": "short"},
    )
    assert short_reason.status_code == 422

    test_conn = api.post("/api/firewall/test-connection", headers=auth_header(users["operator"]))
    assert test_conn.status_code == 200
    assert test_conn.json()["reachable"] is True

    actions = api.get("/api/firewall/actions", headers=viewer)
    assert actions.status_code == 200
    assert actions.json()["total"] == 0
