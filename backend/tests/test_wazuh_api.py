"""Phase 4 Wazuh API, RBAC, synchronization and rollback tests.

Requires a disposable PostgreSQL database via ``TEST_DATABASE_URL``; skipped otherwise.
All Wazuh calls are replaced with deterministic fakes, so no live appliance is contacted.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.routes.integrations import get_indexer_client, get_manager_client
from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.wazuh.exceptions import WazuhError, WazuhErrorCategory
from app.models import Alert, AuditLog, SystemStatus, User
from app.models.role import Role
from app.schemas.wazuh import WazuhConnectionStatus
from app.services import wazuh_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")

    try:
        url = make_url(raw)
    except Exception as exc:  # noqa: BLE001 - never connect to an unsafe URL
        pytest.fail(f"TEST_DATABASE_URL is not a valid URL: {exc}", pytrace=False)
    if url.drivername != "postgresql+psycopg":
        pytest.fail("TEST_DATABASE_URL must use postgresql+psycopg://.", pytrace=False)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    if (url.username or "").lower() in {"postgres", "postgresql"}:
        pytest.fail("Refusing to run as the PostgreSQL superuser.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def wazuh_engine() -> Iterator[Engine]:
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
def db_session(wazuh_engine: Engine) -> Iterator[Session]:
    connection = wazuh_engine.connect()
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
    for username, role_name in (
        ("phase4-admin", "administrator"),
        ("phase4-analyst", "analyst"),
        ("phase4-operator", "operator"),
        ("phase4-viewer", "viewer"),
    ):
        user = User(
            username=username,
            email=f"{username}@example.com",
            hashed_password=hash_password(STRONG_PASSWORD),
            is_active=True,
        )
        user.roles = [seeded_roles[role_name]]
        db_session.add(user)
        created[role_name] = user
    db_session.flush()
    return created


def auth_header(user: User) -> dict[str, str]:
    token, _ = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}


def sample_hit(alert_id: str = "1700000000.123456", level: int = 10) -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-abc",
        "_source": {
            "@timestamp": "2026-12-09T10:11:12.123Z",
            "id": alert_id,
            "rule": {
                "id": "5710",
                "level": level,
                "description": "sshd: brute force trying to get access to the system",
                "groups": ["syslog", "sshd", "authentication_failures"],
            },
            "agent": {"id": "001", "name": "ubuntu-agent", "ip": "192.168.56.10"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "sshd"},
            "data": {
                "srcip": "203.0.113.50",
                "dstip": "192.168.56.10",
                "srcport": 51000,
                "dstport": 22,
                "protocol": "tcp",
            },
            "location": "/var/log/auth.log",
            "full_log": "Failed password for invalid user admin",
        },
    }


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


class FakeManager:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def get_info(self) -> dict[str, Any]:
        return {
            "version": "v4.14.5",
            "revision": "abc",
            "hostname": "wazuh-manager",
            "type": "server",
            "cluster_enabled": False,
        }

    def list_agents(
        self,
        *,
        limit: int,
        offset: int,
        status: str | None = None,
        search: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        self.calls.append(
            {"limit": limit, "offset": offset, "status": status, "search": search}
        )
        return (
            [
                {
                    "id": "001",
                    "name": "ubuntu-agent",
                    "ip": "192.168.56.10",
                    "status": "active",
                    "version": "Wazuh v4.14.5",
                    "os_name": "Ubuntu",
                    "os_version": "24.04",
                    "os_platform": "ubuntu",
                    "last_keep_alive": "2026-12-09T10:00:00Z",
                    "groups": ["default"],
                    "node_name": "node01",
                    "manager": "wazuh-manager",
                }
            ],
            1,
        )

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        return {
            "id": agent_id,
            "name": "ubuntu-agent",
            "ip": "192.168.56.10",
            "status": "active",
            "version": "Wazuh v4.14.5",
            "os_name": "Ubuntu",
            "os_version": "24.04",
            "os_platform": "ubuntu",
            "last_keep_alive": "2026-12-09T10:00:00Z",
            "groups": ["default"],
            "node_name": "node01",
            "manager": "wazuh-manager",
        }


class FakeIndexer:
    def __init__(self, hits: list[dict[str, Any]] | None = None) -> None:
        self.hits = hits or []
        self.search_calls: list[dict[str, Any]] = []
        self.get_calls: list[str] = []

    def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
        self.search_calls.append(kwargs)
        return len(self.hits), self.hits

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        self.get_calls.append(alert_id)
        if not self.hits:
            raise WazuhError(
                "The requested Wazuh alert was not found.",
                category=WazuhErrorCategory.RESOURCE_NOT_FOUND,
            )
        return self.hits[0]


class FailingIndexer(FakeIndexer):
    def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
        self.search_calls.append(kwargs)
        if len(self.search_calls) == 1:
            return 2, [sample_hit("rollback-1")]
        raise WazuhError(
            "The Wazuh Indexer reported a server error.",
            category=WazuhErrorCategory.SERVER_ERROR,
        )


@pytest.fixture()
def wazuh_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = fake_settings()
    monkeypatch.setattr(wazuh_service, "get_settings", lambda: settings)
    return settings


@pytest.fixture()
def fake_manager() -> FakeManager:
    return FakeManager()


@pytest.fixture()
def fake_indexer() -> FakeIndexer:
    return FakeIndexer([sample_hit()])


@pytest.fixture()
def api(
    db_session: Session,
    fake_manager: FakeManager,
    fake_indexer: FakeIndexer,
    wazuh_settings: Settings,
) -> Iterator[TestClient]:
    from app.main import app

    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_manager_client] = lambda: fake_manager
    app.dependency_overrides[get_indexer_client] = lambda: fake_indexer
    app.dependency_overrides[get_settings] = lambda: wazuh_settings
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_wazuh_endpoints_require_authentication(api: TestClient) -> None:
    response = api.get("/api/integrations/wazuh/agents")
    assert response.status_code == 401


def test_wazuh_health_reports_connected_components(
    api: TestClient,
    users: dict[str, User],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        wazuh_service,
        "_manager_status",
        lambda settings: WazuhConnectionStatus(
            configured=True,
            reachable=True,
            latency_ms=2.0,
            version="v4.14.5",
        ),
    )
    monkeypatch.setattr(
        wazuh_service,
        "_indexer_status",
        lambda settings: WazuhConnectionStatus(
            configured=True,
            reachable=True,
            latency_ms=3.0,
            version="2.19.0",
        ),
    )

    response = api.get(
        "/api/integrations/wazuh/health",
        headers=auth_header(users["viewer"]),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["manager"]["reachable"] is True
    assert body["indexer"]["reachable"] is True
    assert body["alerts_index"] == "wazuh-alerts-*"


def test_wazuh_manager_and_agents_are_readable_by_viewers(
    api: TestClient,
    users: dict[str, User],
    fake_manager: FakeManager,
) -> None:
    headers = auth_header(users["viewer"])

    manager = api.get("/api/integrations/wazuh/manager", headers=headers)
    assert manager.status_code == 200
    assert manager.json()["version"] == "v4.14.5"

    agents = api.get(
        "/api/integrations/wazuh/agents",
        headers=headers,
        params={"limit": 25, "offset": 0, "status": "active", "search": "ubuntu"},
    )
    assert agents.status_code == 200
    assert agents.json()["total"] == 1
    assert agents.json()["items"][0]["name"] == "ubuntu-agent"
    assert fake_manager.calls[-1] == {
        "limit": 25,
        "offset": 0,
        "status": "active",
        "search": "ubuntu",
    }

    detail = api.get("/api/integrations/wazuh/agents/001", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["id"] == "001"

    invalid = api.get("/api/integrations/wazuh/agents/not-a-number", headers=headers)
    assert invalid.status_code == 422


def test_wazuh_alerts_apply_filters_and_skip_malformed_documents(
    api: TestClient,
    users: dict[str, User],
    fake_indexer: FakeIndexer,
) -> None:
    fake_indexer.hits = [sample_hit(), {"_index": "wazuh-alerts-*", "_source": {}}]
    headers = auth_header(users["analyst"])
    since = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)
    until = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)

    response = api.get(
        "/api/integrations/wazuh/alerts",
        headers=headers,
        params={
            "since": since.isoformat(),
            "until": until.isoformat(),
            "limit": 25,
            "offset": 10,
            "min_level": 7,
            "max_level": 15,
            "agent_name": "ubuntu-agent",
            "rule_id": "5710",
            "sort": "asc",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert len(body["items"]) == 1
    assert body["items"][0]["alert_id"] == "1700000000.123456"
    assert body["items"][0]["severity"] == "high"
    assert "raw_alert" not in body["items"][0]
    assert fake_indexer.search_calls[-1]["limit"] == 25
    assert fake_indexer.search_calls[-1]["offset"] == 10
    assert fake_indexer.search_calls[-1]["min_level"] == 7
    assert fake_indexer.search_calls[-1]["max_level"] == 15
    assert fake_indexer.search_calls[-1]["agent_name"] == "ubuntu-agent"
    assert fake_indexer.search_calls[-1]["rule_id"] == "5710"
    assert fake_indexer.search_calls[-1]["sort_order"] == "asc"


def test_wazuh_alert_detail_preserves_raw_json(
    api: TestClient,
    users: dict[str, User],
    fake_indexer: FakeIndexer,
) -> None:
    response = api.get(
        "/api/integrations/wazuh/alerts/abc123",
        headers=auth_header(users["analyst"]),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["raw_alert"] == sample_hit()["_source"]
    assert fake_indexer.get_calls == ["abc123"]


def test_wazuh_alerts_reject_invalid_windows(
    api: TestClient,
    users: dict[str, User],
) -> None:
    response = api.get(
        "/api/integrations/wazuh/alerts",
        headers=auth_header(users["analyst"]),
        params={
            "since": "2026-12-09T10:00:00+00:00",
            "until": "2026-12-09T09:00:00+00:00",
        },
    )
    assert response.status_code == 422


def test_sync_requires_operator_or_administrator(
    api: TestClient,
    users: dict[str, User],
    fake_indexer: FakeIndexer,
) -> None:
    for role in ("analyst", "viewer"):
        response = api.post(
            "/api/integrations/wazuh/sync",
            headers=auth_header(users[role]),
        )
        assert response.status_code == 403, role

    response = api.post(
        "/api/integrations/wazuh/sync",
        headers=auth_header(users["operator"]),
        json={"lookback_minutes": 60},
    )
    assert response.status_code == 200
    assert response.json()["created"] == 1
    assert fake_indexer.search_calls


def test_sync_persists_alerts_dedupes_and_preserves_triage_state(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    fake_indexer: FakeIndexer,
) -> None:
    headers = auth_header(users["operator"])

    first = api.post(
        "/api/integrations/wazuh/sync",
        headers=headers,
        json={"lookback_minutes": 60},
    )
    assert first.status_code == 200
    first_stats = first.json()
    assert first_stats["fetched"] == 1
    assert first_stats["created"] == 1
    assert first_stats["duplicates"] == 0

    alert = db_session.scalar(select(Alert))
    assert alert is not None
    assert alert.wazuh_alert_id == "1700000000.123456"
    assert alert.rule_id == "5710"
    assert alert.rule_level == 10
    assert str(alert.source_ip) == "203.0.113.50"
    assert str(alert.destination_ip) == "192.168.56.10"
    assert alert.raw_alert == sample_hit()["_source"]
    assert alert.status == "new"

    alert.status = "triaged"
    db_session.flush()

    second = api.post(
        "/api/integrations/wazuh/sync",
        headers=headers,
        json={"lookback_minutes": 60},
    )
    assert second.status_code == 200
    second_stats = second.json()
    assert second_stats["created"] == 0
    assert second_stats["duplicates"] == 1

    db_session.expire_all()
    alert = db_session.scalar(select(Alert))
    assert alert is not None
    assert alert.status == "triaged"
    assert db_session.scalar(select(func.count()).select_from(Alert)) == 1

    audit = db_session.scalar(
        select(AuditLog).where(AuditLog.action == "wazuh.sync")
    )
    assert audit is not None


def test_sync_keeps_committed_batches_and_releases_lock_on_upstream_failure(
    db_session: Session,
) -> None:
    # Phase 5 semantics: ingestion commits per fetched page, so a failure on a
    # later page keeps earlier batches, records a failed run, and frees the lock.
    settings = fake_settings(
        wazuh_sync_page_size=1,
        wazuh_max_alerts_per_sync=10,
    )
    indexer = FailingIndexer()

    with pytest.raises(WazuhError):
        wazuh_service.sync_wazuh_alerts(
            db_session,
            indexer_client=indexer,  # type: ignore[arg-type]
            settings=settings,
        )

    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Alert)) == 1

    status = db_session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == "wazuh-alert-ingestion")
    )
    assert status is not None
    assert status.details is not None
    assert status.details["status"] == "failed"
    assert status.details["inserted"] == 1

    # The process lock must be available again for the next run.
    assert wazuh_service._SYNC_LOCK.acquire(blocking=False) is True
    wazuh_service._SYNC_LOCK.release()


def test_sync_rejects_concurrent_runs(db_session: Session) -> None:
    settings = fake_settings()
    indexer = FakeIndexer([sample_hit()])

    assert wazuh_service._SYNC_LOCK.acquire(blocking=False) is True
    try:
        with pytest.raises(Exception) as error:
            wazuh_service.sync_wazuh_alerts(
                db_session,
                indexer_client=indexer,  # type: ignore[arg-type]
                settings=settings,
            )
        assert getattr(error.value, "status_code", None) == 409
    finally:
        wazuh_service._SYNC_LOCK.release()
