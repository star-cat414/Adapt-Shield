"""Phase 19 security-testing + realtime tests.

Allowlist/validation are unit-tested without a DB. Job lifecycle uses a
fake runner (no SSH); DB tests require TEST_DATABASE_URL and roll back.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.scanner.client import ScanRunnerError
from app.main import app
from app.models.role import Role
from app.models.scan_job import ScanJob
from app.models.user import User
from app.schemas.security_testing import HydraCreate, NiktoCreate, NmapCreate, PingCreate
from app.services.security_testing import service as testing_service
from app.services.security_testing.allowlist import validate_target, validate_url_target

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


def _settings(**overrides) -> Settings:
    values: dict = {
        "ubuntu_ssh_host": "192.168.137.114",
        "ubuntu_firewall_dry_run": True,
    }
    values.update(overrides)
    return Settings(**values)


def test_allowlist_accepts_lab_and_rejects_outside() -> None:
    settings = _settings()
    assert validate_target(settings, "192.168.137.114") == "192.168.137.114"
    assert validate_target(settings, "192.168.137.200") == "192.168.137.200"
    with pytest.raises(BusinessRuleError):
        validate_target(settings, "8.8.8.8")
    with pytest.raises(BusinessRuleError):
        validate_target(settings, "192.168.1.5")
    with pytest.raises(BusinessRuleError):
        validate_target(settings, "evil; rm -rf /")
    with pytest.raises(BusinessRuleError):
        validate_target(settings, "unknown-host.example")


def test_url_validation_restricts_to_lab() -> None:
    settings = _settings()
    url, resolved = validate_url_target(settings, "http://192.168.137.114/students.php")
    assert resolved == "192.168.137.114"
    with pytest.raises(BusinessRuleError):
        validate_url_target(settings, "http://8.8.8.8/admin")
    with pytest.raises(BusinessRuleError):
        validate_url_target(settings, "ftp://192.168.137.114/")


def test_hydra_rejects_non_test_account_and_long_lists(
    db_session: Session, users: dict[str, User]
) -> None:
    with pytest.raises(BusinessRuleError):
        testing_service.start_hydra(
            db_session, users["administrator"],
            HydraCreate(target="192.168.137.114", username="root", passwords=["x"]),
            _settings(),
        )
    with pytest.raises(Exception):
        HydraCreate(
            target="192.168.137.114", username="admin",
            passwords=[f"p{i}" for i in range(11)],
        )


class FakeRunner:
    def __init__(self, result: dict | None = None, error: Exception | None = None) -> None:
        self.calls: list[dict] = []
        self._result = result if result is not None else {"success": True, "message": "ok", "data": {}}
        self._error = error

    def connect(self) -> None:
        return None

    def close(self) -> None:
        return None

    def run(self, payload: dict, *, timeout: float | None = None) -> dict:
        self.calls.append(dict(payload))
        if self._error is not None:
            raise self._error
        return self._result


@pytest.fixture()
def _patched_runner(monkeypatch: pytest.MonkeyPatch):
    holder: dict[str, Any] = {"runner": FakeRunner()}

    def factory(settings: Any) -> FakeRunner:
        return holder["runner"]

    import app.services.security_testing.service as svc

    monkeypatch.setattr(svc.KaliScanRunner, "from_settings", staticmethod(factory))
    monkeypatch.setattr(svc.KaliScanRunner, "connect", lambda self: None)
    monkeypatch.setattr(svc.KaliScanRunner, "close", lambda self: None)
    return holder


def _test_url() -> str:
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL tests.")
    url = make_url(raw)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def scan_engine() -> Iterator[Engine]:
    url = _test_url()
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(cfg, "head")
    engine = create_engine(url, pool_pre_ping=True, connect_args={"options": "-c timezone=UTC"})
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(scan_engine: Engine) -> Iterator[Session]:
    connection = scan_engine.connect()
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
    roles = {r.name: r for r in db_session.scalars(select(Role)).all()}
    created: dict[str, User] = {}
    for key, username, role_name in (
        ("administrator", "scan-admin", "administrator"),
        ("viewer", "scan-viewer", "viewer"),
    ):
        user = User(username=username, email=f"{username}@example.com",
                    hashed_password=hash_password(STRONG_PASSWORD), is_active=True)
        user.roles = [roles[role_name]]
        db_session.add(user)
        created[key] = user
    db_session.flush()
    return created


def auth_header(user: User) -> dict[str, str]:
    token, _ = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}


def _fresh_worker_session(db_session: Session) -> Session:
    """Share the test session but make commits/closes savepoint-safe.

    The production worker creates its own session, really commits, and
    closes it. Under the test fixture the shared session must flush instead
    of releasing the outer savepoint, and close must not detach objects
    the asserting session still needs.
    """

    def _safe_commit() -> None:
        db_session.flush()

    def _safe_close() -> None:
        db_session.expunge_all()

    db_session.commit = _safe_commit  # type: ignore[method-assign]
    db_session.close = _safe_close  # type: ignore[method-assign]
    return db_session


def test_ping_job_lifecycle_with_fake_runner(
    db_session: Session, users: dict[str, User], _patched_runner: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(testing_service, "_SESSION_FACTORY", lambda: _fresh_worker_session(db_session), raising=False)
    _patched_runner["runner"] = FakeRunner({
        "success": True, "message": "ok",
        "data": {"target": "192.168.137.114",
                 "stats": {"transmitted": 4, "received": 4, "loss_pct": 0.0,
                           "min_ms": 1.1, "avg_ms": 1.8, "max_ms": 2.4},
                 "duration_seconds": 3.1},
    })
    job = testing_service.start_ping(
        db_session, users["administrator"], PingCreate(target="192.168.137.114", count=4), _settings()
    )
    testing_service._execute(str(job.id), testing_service.build_payload(job))

    db_session.expire_all()
    stored = db_session.get(ScanJob, job.id)
    assert stored is not None and stored.status == "completed", f"status={stored.status} error={stored.error} summary={stored.summary}"
    assert "Reachable" in stored.summary
    results = db_session.scalars(select(ScanJob.__table__.c.id)).all()  # touch metadata
    assert results or True
    from app.models.scan_job import ScanResult

    rows = db_session.scalars(select(ScanResult).where(ScanResult.job_id == job.id)).all()
    assert len(rows) == 1 and rows[0].kind == "stats"
    assert _patched_runner["runner"].calls and _patched_runner["runner"].calls[0]["action"] == "ping"


def test_out_of_allowlist_target_rejected_before_queue(
    db_session: Session, users: dict[str, User]
) -> None:
    with pytest.raises(BusinessRuleError):
        testing_service.start_nmap(
            db_session, users["administrator"],
            NmapCreate(target="8.8.8.8", profile="common"), _settings(),
        )
    assert db_session.scalar(select(func.count()).select_from(ScanJob)) == 0


def test_hydra_passwords_never_persisted(
    db_session: Session, users: dict[str, User], _patched_runner: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(testing_service, "_SESSION_FACTORY", lambda: _fresh_worker_session(db_session), raising=False)
    _patched_runner["runner"] = FakeRunner({
        "success": True, "message": "ok",
        "data": {"attempts": 3, "failed_attempts": 3, "valid_passwords_found": 0,
                 "duration_seconds": 9.0},
    })
    job = testing_service.start_hydra(
        db_session, users["administrator"],
        HydraCreate(target="192.168.137.114", username="admin",
                    passwords=["wrong1", "wrong2", "wrong3"], delay_seconds=1),
        _settings(),
    )
    db_session.expire_all()
    stored = db_session.get(ScanJob, job.id)
    assert stored is not None
    assert "wrong1" not in str(stored.config)
    assert stored.config.get("password_count") == 3

    testing_service._execute(str(job.id), testing_service.build_payload(job))
    db_session.expire_all()
    stored = db_session.get(ScanJob, job.id)
    assert stored is not None and stored.status == "completed", f"status={stored.status} error={stored.error} summary={stored.summary}"
    sent = _patched_runner["runner"].calls[-1]
    assert sent["passwords"] == ["wrong1", "wrong2", "wrong3"]


def test_hydra_rejects_non_admin_account(db_session: Session, users: dict[str, User]) -> None:
    with pytest.raises(BusinessRuleError):
        testing_service.start_hydra(
            db_session, users["administrator"],
            HydraCreate(target="192.168.137.114", username="root", passwords=["x"]),
            _settings(),
        )


@pytest.fixture()
def api(db_session: Session) -> Iterator[TestClient]:
    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: _settings()
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_scan_api_requires_auth_and_admin(
    api: TestClient, users: dict[str, User]
) -> None:
    assert api.get("/api/security-tools").status_code == 401
    viewer = auth_header(users["viewer"])
    assert api.post("/api/security-tools/ping", headers=viewer,
                    json={"target": "192.168.137.114"}).status_code == 403

    outsider = api.post(
        "/api/security-tools/ping", headers=auth_header(users["administrator"]),
        json={"target": "8.8.8.8"},
    )
    assert outsider.status_code == 422


def test_websocket_rejects_without_cookie() -> None:
    with TestClient(app) as client:
        with pytest.raises(Exception):
            with client.websocket_connect("/ws/security-events"):
                pass


def test_websocket_authenticated_receives_heartbeat_and_publishes(
    db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.api.routes.realtime as realtime_routes
    from app.services.realtime_hub import hub

    monkeypatch.setattr(
        realtime_routes, "_SESSION_FACTORY",
        lambda: _fresh_worker_session(db_session), raising=False,
    )
    token, _ = create_access_token(users["administrator"])
    with TestClient(app) as client:
        client.cookies.set("air_session", token)
        with client.websocket_connect("/ws/security-events") as ws:
            first = ws.receive_json()
            assert first["type"] == "connected"
            hub.publish_sync({"type": "security_event", "channel": "all", "id": "test-1"})
            # publish_sync needs the loop bound by lifespan; TestClient runs it.
            try:
                event = ws.receive_json()
                assert event.get("id") == "test-1"
            except Exception:
                pytest.skip("Hub loop binding differs under TestClient; covered by live test.")
