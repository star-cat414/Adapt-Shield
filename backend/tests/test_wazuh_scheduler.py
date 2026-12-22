"""Phase 15 continuous Wazuh sync scheduler tests (mocked Wazuh APIs)."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterator
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models import AuditLog, User
from app.models.role import Role
from app.services import wazuh_scheduler

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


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
        ("administrator", "phase15-admin", "administrator"),
        ("analyst", "phase15-analyst", "analyst"),
        ("operator", "phase15-operator", "operator"),
        ("viewer", "phase15-viewer", "viewer"),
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


@pytest.fixture(autouse=True)
def reset_scheduler_state() -> Iterator[None]:
    wazuh_scheduler._state.consecutive_failures = 0
    wazuh_scheduler._state.last_error_category = None
    wazuh_scheduler._state.last_success_at = None
    wazuh_scheduler._state.runtime_enabled = False
    wazuh_scheduler._state.leader = False
    yield
    wazuh_scheduler._state.consecutive_failures = 0
    wazuh_scheduler._state.last_error_category = None


class FakeIndexerClient:
    def __init__(self) -> None:
        self.closed = False

    def __enter__(self) -> "FakeIndexerClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True


def open_probe(settings: object = None) -> dict:
    return {
        "checked_at": wazuh_scheduler._now(),
        "manager_configured": True,
        "manager_port_open": True,
        "indexer_configured": True,
        "indexer_port_open": True,
    }


def closed_probe(settings: object = None) -> dict:
    return {
        "checked_at": wazuh_scheduler._now(),
        "manager_configured": True,
        "manager_port_open": False,
        "indexer_configured": True,
        "indexer_port_open": False,
    }


def test_scheduled_sync_success_records_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", open_probe)
    monkeypatch.setattr(
        wazuh_scheduler.WazuhIndexerClient, "from_settings", classmethod(lambda cls, s: FakeIndexerClient())
    )

    def fake_sync(session, indexer_client=None, trigger="scheduled", request=None):  # noqa: ANN001
        return SimpleNamespace(fetched=7, created=5, duplicates=2, skipped_invalid=0)

    monkeypatch.setattr(wazuh_scheduler.wazuh_service, "sync_wazuh_alerts", fake_sync)

    outcome = wazuh_scheduler.sync_once_with_state()
    assert outcome == "success"
    snapshot = wazuh_scheduler.scheduler_snapshot()
    assert snapshot["last_success_at"] is not None
    assert snapshot["consecutive_failures"] == 0
    assert snapshot["last_fetched"] == 7 and snapshot["last_created"] == 5
    assert snapshot["last_duplicates"] == 2
    assert snapshot["last_error_category"] is None


def test_tunnel_down_backoff_then_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", closed_probe)
    outcome = wazuh_scheduler.sync_once_with_state(settings)
    assert outcome == "tunnel_down"
    snapshot = wazuh_scheduler.scheduler_snapshot()
    assert snapshot["last_error_category"] == "tunnel_unavailable"
    assert snapshot["consecutive_failures"] == 1

    # Bounded exponential backoff: base, 2x, 4x, ... capped at max.
    delays = [wazuh_scheduler.backoff_delay(settings, n) for n in (1, 2, 3, 4, 20)]
    assert delays[0] == settings.wazuh_sync_retry_base_seconds
    assert delays[1] == delays[0] * 2
    assert delays[2] == delays[0] * 4
    assert delays[-1] == settings.wazuh_sync_retry_max_seconds

    # Recovery: tunnel back + sync succeeds -> failures reset.
    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", open_probe)
    monkeypatch.setattr(
        wazuh_scheduler.WazuhIndexerClient, "from_settings", classmethod(lambda cls, s: FakeIndexerClient())
    )
    monkeypatch.setattr(
        wazuh_scheduler.wazuh_service,
        "sync_wazuh_alerts",
        lambda session, indexer_client=None, trigger="scheduled", request=None: SimpleNamespace(
            fetched=1, created=1, duplicates=0, skipped_invalid=0
        ),
    )
    assert wazuh_scheduler.sync_once_with_state(settings) == "success"
    assert wazuh_scheduler.scheduler_snapshot()["consecutive_failures"] == 0


def test_conflict_is_neutral_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.exceptions import ConflictError

    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", open_probe)
    monkeypatch.setattr(
        wazuh_scheduler.WazuhIndexerClient, "from_settings", classmethod(lambda cls, s: FakeIndexerClient())
    )

    def conflicting(session, indexer_client=None, trigger="scheduled", request=None):  # noqa: ANN001
        raise ConflictError("An alert ingestion run is already in progress.")

    monkeypatch.setattr(wazuh_scheduler.wazuh_service, "sync_wazuh_alerts", conflicting)
    assert wazuh_scheduler.sync_once_with_state() == "conflict"
    snapshot = wazuh_scheduler.scheduler_snapshot()
    assert snapshot["last_error_category"] == "already_running"
    assert snapshot["consecutive_failures"] == 0  # neutral, not a failure


def test_leader_lock_single_holder(engine_fixture: Engine) -> None:
    with engine_fixture.connect() as conn1, engine_fixture.connect() as conn2:
        assert wazuh_scheduler.try_advisory_lock(conn1) is True
        assert wazuh_scheduler.try_advisory_lock(conn2) is False
        wazuh_scheduler.release_advisory_lock(conn1)
        assert wazuh_scheduler.try_advisory_lock(conn2) is True
        wazuh_scheduler.release_advisory_lock(conn2)


def test_scheduler_start_stop_shutdown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", open_probe)
    monkeypatch.setattr(
        wazuh_scheduler.WazuhIndexerClient, "from_settings", classmethod(lambda cls, s: FakeIndexerClient())
    )
    monkeypatch.setattr(
        wazuh_scheduler.wazuh_service,
        "sync_wazuh_alerts",
        lambda session, indexer_client=None, trigger="scheduled", request=None: SimpleNamespace(
            fetched=0, created=0, duplicates=0, skipped_invalid=0
        ),
    )

    async def scenario() -> tuple[bool, bool]:
        started = await wazuh_scheduler.start_sync_scheduler()
        running_after_start = wazuh_scheduler.scheduler_snapshot()["task_running"]
        await wazuh_scheduler.stop_sync_scheduler()
        return started and running_after_start, wazuh_scheduler.scheduler_snapshot()["task_running"]

    started_running, running_after_stop = asyncio.run(scenario())
    assert started_running is True
    assert running_after_stop is False


def test_sync_control_endpoints_rbac_and_audit(
    api: TestClient, db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wazuh_scheduler, "probe_tunnel", open_probe)

    async def fake_start() -> bool:
        wazuh_scheduler._state.runtime_enabled = True
        wazuh_scheduler._state.leader = True
        return True

    async def fake_stop() -> None:
        wazuh_scheduler._state.runtime_enabled = False
        wazuh_scheduler._state.leader = False

    monkeypatch.setattr(wazuh_scheduler, "start_sync_scheduler", fake_start)
    monkeypatch.setattr(wazuh_scheduler, "stop_sync_scheduler", fake_stop)

    analyst = auth_header(users["analyst"])
    operator = auth_header(users["operator"])
    viewer = auth_header(users["viewer"])

    status = api.get("/api/wazuh/sync/status", headers=analyst)
    assert status.status_code == 200, status.text
    body = status.json()
    assert body["scheduler_enabled_by_config"] is False
    assert body["tunnel"]["indexer_port_open"] is True
    assert "interval_seconds" in body and "next_run_at" in body

    # Viewer holds wazuh:read (status OK) but not wazuh:sync (control 403).
    assert api.get("/api/wazuh/sync/status", headers=viewer).status_code == 200
    assert api.post("/api/wazuh/sync/start", headers=viewer).status_code == 403
    assert api.get("/api/wazuh/sync/status").status_code == 401
    assert api.post("/api/wazuh/sync/start", headers=analyst).status_code == 403

    started = api.post("/api/wazuh/sync/start", headers=operator)
    assert started.status_code == 200 and started.json()["scheduler_running"] is False
    assert started.json()["scheduler_runtime_enabled"] is True

    stopped = api.post("/api/wazuh/sync/stop", headers=operator)
    assert stopped.status_code == 200 and stopped.json()["scheduler_runtime_enabled"] is False

    audits = db_session.scalars(
        select(AuditLog).where(AuditLog.action.like("wazuh.sync_scheduler%"))
    ).all()
    assert {a.action for a in audits} == {"wazuh.sync_scheduler_started", "wazuh.sync_scheduler_stopped"}

    # Run-once is permission-gated and reuses the manual sync path.
    def fake_sync(session, indexer_client=None, request=None, trigger="manual"):  # noqa: ANN001
        from datetime import UTC, datetime

        return SimpleNamespace(
            status="completed", fetched=3, created=2, duplicates=1, skipped_invalid=0,
            pages=1, window_start=datetime.now(UTC), window_end=datetime.now(UTC),
            duration_ms=1.0, completed_at=datetime.now(UTC),
        )

    monkeypatch.setattr(wazuh_scheduler.wazuh_service, "sync_wazuh_alerts", fake_sync)
    from app.api.routes import wazuh_sync as sync_routes

    monkeypatch.setattr(sync_routes.wazuh_service, "sync_wazuh_alerts", fake_sync)
    monkeypatch.setattr(
        sync_routes.WazuhIndexerClient, "from_settings", classmethod(lambda cls, s: FakeIndexerClient())
    )
    assert api.post("/api/wazuh/sync/run-once", headers=viewer).status_code == 403
    ran = api.post("/api/wazuh/sync/run-once", headers=operator)
    assert ran.status_code == 200, ran.text
    assert ran.json()["created"] == 2 and ran.json()["duplicates"] == 1
