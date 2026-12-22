"""Centralized infrastructure health: classification, caching, transitions, API."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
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
from app.integrations.ubuntu_firewall.exceptions import (
    FirewallError,
    FirewallErrorCategory,
)
from app.integrations.ubuntu_firewall.firewall_client import parse_default_policies
from app.integrations.ubuntu_firewall.schemas import HelperResult, UfwRule
from app.main import app
from app.models.role import Role
from app.models.system_status import SystemStatus
from app.models.user import User
from app.schemas.health import ComponentHealth, HealthResponse
from app.schemas.infrastructure import InfrastructureComponentRead
from app.schemas.wazuh import WazuhConnectionStatus, WazuhHealthResponse
from app.services import infrastructure_health as svc
from app.services import wazuh_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


# --------------------------------------------------------------------------- #
# Pure classification helpers
# --------------------------------------------------------------------------- #


def test_ssh_category_classification() -> None:
    assert svc.ssh_status_for_category(FirewallErrorCategory.AUTHENTICATION_FAILED) == "AUTH_FAILED"
    assert svc.ssh_status_for_category(FirewallErrorCategory.TIMEOUT) == "TIMEOUT"
    assert svc.ssh_status_for_category(FirewallErrorCategory.CONNECTION_REFUSED) == "OFFLINE"
    assert svc.ssh_status_for_category(FirewallErrorCategory.HOST_KEY_MISMATCH) == "CONFIG_ERROR"
    assert svc.ssh_status_for_category(FirewallErrorCategory.NOT_CONFIGURED) == "CONFIG_ERROR"
    assert svc.ssh_status_for_category(FirewallErrorCategory.SSH_ERROR) == "OFFLINE"


def test_parse_default_policies() -> None:
    text = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
    assert parse_default_policies(text) == ("deny", "allow")
    assert parse_default_policies("Status: active\n") == (None, None)
    assert parse_default_policies("") == (None, None)


def _ufw_error(message: str, helper_error: str) -> FirewallError:
    return FirewallError(
        message,
        category=FirewallErrorCategory.HELPER_ERROR,
        details={"helper_error": helper_error, "exit_code": 3},
    )


def test_ufw_helper_error_classification() -> None:
    missing = _ufw_error("failed", "ufw_error:/usr/sbin/ufw: No such file or directory")
    assert svc._classify_ufw_helper_error(missing)[0] == "NOT_INSTALLED"
    denied = _ufw_error("failed", "permission denied while reading")
    assert svc._classify_ufw_helper_error(denied)[0] == "PERMISSION_DENIED"
    other = _ufw_error("failed", "ufw_error:boom")
    assert svc._classify_ufw_helper_error(other)[0] == "ERROR"


# --------------------------------------------------------------------------- #
# Service-level probes with fakes (no network, no database)
# --------------------------------------------------------------------------- #


class _FakeFirewallClient:
    def __init__(self, *, active: bool = True, error: FirewallError | None = None) -> None:
        self._active = active
        self._error = error
        self.calls = 0

    def status(self) -> tuple[HelperResult, list[UfwRule], bool]:
        self.calls += 1
        if self._error is not None:
            raise self._error
        text = (
            "Status: active\n\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
            "[ 1] 80/tcp ALLOW IN 192.168.137.0/24\n[ 2] 22/tcp ALLOW IN 192.168.137.207\n"
        )
        result = HelperResult(
            success=True, action="status", ip=None, message=text,
            error=None, dry_run=False, exit_code=0,
        )
        rules = [
            UfwRule(number=1, to_text="80/tcp", action="ALLOW IN", from_text="192.168.137.0/24", comment=None, raw=""),
            UfwRule(number=2, to_text="22/tcp", action="ALLOW IN", from_text="192.168.137.207", comment=None, raw=""),
        ]
        return result, rules, self._active


def _fake_settings() -> Settings:
    return Settings(
        environment="testing",
        infrastructure_health_cache_seconds=30,
        ubuntu_firewall_enabled=True,
        ubuntu_ssh_host="192.0.2.60",
        ubuntu_ssh_username="hennel",
        ubuntu_ssh_password="test-only-password",
        ubuntu_ssh_known_hosts_file="C:/air-certs/ubuntu-known_hosts",
    )


def _ssh_ok(_settings: Settings) -> tuple[InfrastructureComponentRead, None]:
    now = datetime.now(UTC)
    return InfrastructureComponentRead(
        component="ubuntu_ssh", status="ONLINE", detail="ok",
        last_checked=now, last_success=now, host="192.0.2.60",
        hostname="ubuntu-test", port=22,
    ), None


def _ssh_auth_failed(_settings: Settings) -> tuple[InfrastructureComponentRead, FirewallError]:
    now = datetime.now(UTC)
    err = FirewallError(
        "SSH authentication failed.", category=FirewallErrorCategory.AUTHENTICATION_FAILED
    )
    return InfrastructureComponentRead(
        component="ubuntu_ssh", status="AUTH_FAILED", detail=err.message,
        last_checked=now, error="authentication_failed",
        host="192.0.2.60", port=22,
    ), err


@pytest.fixture()
def _patched_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    svc.reset_infrastructure_health_cache()
    monkeypatch.setattr(
        svc.health_service, "build_system_health",
        lambda: HealthResponse(
            status="ok", service="testsvc", version="0", environment="testing",
            timestamp=datetime.now(UTC), uptime_seconds=1.0,
            components={
                "api": ComponentHealth(status="ok", latency_ms=0.0),
                "database": ComponentHealth(status="ok", latency_ms=1.0),
            },
        ),
    )

    def _fake_wazuh(settings: Settings) -> WazuhHealthResponse:
        return WazuhHealthResponse(
            status="ok",
            manager=WazuhConnectionStatus(
                configured=True, reachable=True, latency_ms=5.0,
                version="v4.0.0", detail="ok", error_category=None,
            ),
            indexer=WazuhConnectionStatus(
                configured=True, reachable=True, latency_ms=4.0,
                version="7.10.2", detail="ok", error_category=None,
            ),
            alerts_index="wazuh-alerts-*", last_sync_at=None,
            last_sync_status=None, timestamp=datetime.now(UTC),
        )

    monkeypatch.setattr(wazuh_service, "build_health", _fake_wazuh)
    yield  # type: ignore[misc]
    svc.reset_infrastructure_health_cache()


def _by_component(payload: Any) -> dict[str, Any]:
    return {c.component: c for c in payload.components}


def test_service_online_ssh_and_active_ufw(_patched_probes: None) -> None:
    payload = svc.get_infrastructure_health(
        None, _fake_settings(),
        firewall_client=_FakeFirewallClient(active=True), ssh_probe=_ssh_ok,
    )
    comps = _by_component(payload)
    assert comps["ubuntu_ssh"].status == "ONLINE"
    assert comps["ubuntu_ssh"].hostname == "ubuntu-test"
    assert comps["ufw"].status == "ONLINE"
    assert comps["ufw"].firewall_state == "ACTIVE"
    assert comps["ufw"].default_incoming == "deny"
    assert comps["ufw"].default_outgoing == "allow"
    assert comps["ufw"].rule_count == 2
    assert comps["fastapi"].status == "ONLINE"
    assert comps["postgresql"].status == "ONLINE"
    assert comps["wazuh"].status == "ONLINE"


def test_service_inactive_ufw_is_online_not_offline(_patched_probes: None) -> None:
    payload = svc.get_infrastructure_health(
        None, _fake_settings(),
        firewall_client=_FakeFirewallClient(active=False), ssh_probe=_ssh_ok,
    )
    ufw = _by_component(payload)["ufw"]
    assert ufw.status == "ONLINE"
    assert ufw.firewall_state == "INACTIVE"
    assert ufw.active is False


def test_service_ssh_auth_failure_marks_ufw_offline(_patched_probes: None) -> None:
    payload = svc.get_infrastructure_health(
        None, _fake_settings(),
        firewall_client=_FakeFirewallClient(), ssh_probe=_ssh_auth_failed,
    )
    comps = _by_component(payload)
    assert comps["ubuntu_ssh"].status == "AUTH_FAILED"
    assert comps["ufw"].status == "OFFLINE"
    assert "SSH authentication failed" in (comps["ufw"].detail or "")
    # Independent components unaffected.
    assert comps["postgresql"].status == "ONLINE"


def test_service_ufw_not_installed(_patched_probes: None) -> None:
    client = _FakeFirewallClient(
        error=_ufw_error("Failed to read UFW status", "ufw_error:No such file or directory")
    )
    payload = svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client, ssh_probe=_ssh_ok
    )
    ufw = _by_component(payload)["ufw"]
    assert ufw.status == "NOT_INSTALLED"
    assert ufw.installed is False


def test_service_cache_and_force_refresh(_patched_probes: None) -> None:
    calls = {"ssh": 0}

    def counting_probe(settings: Settings) -> tuple[InfrastructureComponentRead, None]:
        calls["ssh"] += 1
        return _ssh_ok(settings)

    client = _FakeFirewallClient()
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client, ssh_probe=counting_probe
    )
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client, ssh_probe=counting_probe
    )
    assert calls["ssh"] == 1
    assert client.calls == 1
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client,
        ssh_probe=counting_probe, force_refresh=True,
    )
    assert calls["ssh"] == 2


def test_service_publishes_only_transitions(
    _patched_probes: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    published: list[dict[str, Any]] = []
    monkeypatch.setattr(svc.hub, "publish_sync", lambda msg: published.append(msg))
    client = _FakeFirewallClient()
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client, ssh_probe=_ssh_ok,
        force_refresh=True,
    )
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client, ssh_probe=_ssh_ok,
        force_refresh=True,
    )
    assert published == []
    svc.get_infrastructure_health(
        None, _fake_settings(), firewall_client=client,
        ssh_probe=_ssh_auth_failed, force_refresh=True,
    )
    ssh_events = [m for m in published if m.get("component") == "ubuntu_ssh"]
    assert len(ssh_events) == 1
    assert ssh_events[0]["status"] == "AUTH_FAILED"
    assert ssh_events[0]["type"] == "infrastructure_status"


# --------------------------------------------------------------------------- #
# API authorization (PostgreSQL integration, skipped without TEST_DATABASE_URL)
# --------------------------------------------------------------------------- #


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")
    url = make_url(raw)
    if url.drivername != "postgresql+psycopg" or not (url.database or "").endswith("_test"):
        pytest.fail("TEST_DATABASE_URL must point at a *_test PostgreSQL database.")
    return raw


@pytest.fixture(scope="module")
def infra_engine() -> Iterator[Engine]:
    url = _guard_test_database_url()
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(cfg, "head")
    engine = create_engine(url, pool_pre_ping=True, connect_args={"options": "-c timezone=UTC"})
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(infra_engine: Engine) -> Iterator[Session]:
    connection = infra_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def infra_users(db_session: Session) -> dict[str, User]:
    seed_default_roles(db_session)
    db_session.flush()
    roles = {role.name: role for role in db_session.scalars(select(Role)).all()}
    created: dict[str, User] = {}
    for key, username, role_name in (
        ("administrator", "infra-admin", "administrator"),
        ("viewer", "infra-viewer", "viewer"),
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


def _header(user: User) -> dict[str, str]:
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
        svc.reset_infrastructure_health_cache()


def test_infrastructure_endpoint_authz(
    api: TestClient, db_session: Session, infra_users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    svc.reset_infrastructure_health_cache()
    monkeypatch.setattr(svc, "_probe_ssh", _ssh_ok)
    monkeypatch.setattr(svc, "_default_firewall_client", lambda settings: _FakeFirewallClient())
    monkeypatch.setattr(svc, "get_settings", _fake_settings)
    monkeypatch.setattr(
        svc.wazuh_service, "build_health",
        lambda settings: WazuhHealthResponse(
            status="ok",
            manager=WazuhConnectionStatus(configured=True, reachable=True, version="v4.0.0"),
            indexer=WazuhConnectionStatus(configured=True, reachable=True, version="7.10.2"),
            alerts_index="wazuh-alerts-*", timestamp=datetime.now(UTC),
        ),
    )

    assert api.get("/api/system/infrastructure").status_code == 401
    assert api.get(
        "/api/system/infrastructure", headers=_header(infra_users["viewer"])
    ).status_code == 403

    resp = api.get(
        "/api/system/infrastructure", headers=_header(infra_users["administrator"])
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    comps = {c["component"]: c for c in payload["components"]}
    assert comps["ubuntu_ssh"]["status"] == "ONLINE"
    assert comps["ubuntu_ssh"]["hostname"] == "ubuntu-test"
    assert comps["ufw"]["status"] == "ONLINE"
    assert comps["ufw"]["firewall_state"] == "ACTIVE"
    assert comps["ufw"]["default_incoming"] == "deny"
    # Latest results persisted for the SSH/UFW components.
    rows = db_session.scalars(
        select(SystemStatus).where(SystemStatus.component_name.in_(["ubuntu_ssh", "ufw"]))
    ).all()
    assert {r.component_name for r in rows} == {"ubuntu_ssh", "ufw"}
