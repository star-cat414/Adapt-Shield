"""Phase 5 alert ingestion tests.

Unit tests (normalization, deduplication, scheduling) never touch a database
or a live Wazuh deployment. PostgreSQL/API tests require ``TEST_DATABASE_URL``
pointing at a disposable ``*_test`` database and are skipped otherwise.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Iterator
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.routes.integrations import get_indexer_client
from app.core.config import Settings
from app.core.exceptions import ConflictError
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.wazuh.exceptions import WazuhError, WazuhErrorCategory
from app.models import Alert, SystemStatus, User
from app.models.role import Role
from app.services import wazuh_scheduler, wazuh_service
from app.services.alert_ingestion import (
    INGESTION_LOCK,
    InvalidAlertDocument,
    compute_fingerprint,
    normalize_for_ingestion,
    run_ingestion,
    unique_in_batch,
    validate_ip,
    validate_port,
)
from app.services.alert_ingestion.ingestion_service import get_ingestion_status

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


# --------------------------------------------------------------------------- #
# Sample documents
# --------------------------------------------------------------------------- #


def standard_hit(alert_id: str = "1700000000.111", level: int = 10) -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-std",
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
                "protocol": "TCP",
            },
            "location": "/var/log/auth.log",
            "full_log": "Failed password for invalid user admin",
        },
    }


def suricata_hit(alert_id: str = "1700000000.222") -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-suricata",
        "_source": {
            "@timestamp": "2026-12-09T10:12:00.000Z",
            "id": alert_id,
            "rule": {
                "id": "86601",
                "level": 12,
                "description": "Suricata: ET SCAN Nmap Scripting Engine User-Agent",
                "groups": ["suricata", "ids"],
            },
            "agent": {"id": "001", "name": "ubuntu-agent"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "suricata"},
            "data": {
                "src_ip": "198.51.100.7",
                "dest_ip": "192.168.56.10",
                "src_port": 44321,
                "dest_port": 80,
                "proto": "TCP",
                "alert": {
                    "signature": "ET SCAN Nmap UA",
                    "category": "Attempted Information Leak",
                    "severity": 1,
                },
            },
            "location": "/var/log/suricata/eve.json",
        },
    }


def nginx_hit(alert_id: str = "1700000000.333") -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-nginx",
        "_source": {
            "@timestamp": "2026-12-09T10:13:00.000Z",
            "id": alert_id,
            "rule": {
                "id": "31153",
                "level": 5,
                "description": "Nginx: Suspicious HTTP request",
                "groups": ["nginx", "web"],
            },
            "agent": {"id": "001", "name": "ubuntu-agent"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "nginx"},
            "data": {
                "srcip": "203.0.113.99",
                "url": "/admin/login?user=admin",
                "http_method": "post",
                "http_status_code": "401",
                "protocol": "http",
            },
            "location": "/var/log/nginx/access.log",
        },
    }


def fingerprint_hit() -> dict[str, Any]:
    hit = standard_hit()
    hit["_source"].pop("id")
    hit.pop("_id")
    hit["_source"]["full_log"] = "Repeated connection attempts"
    return hit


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
# Normalization unit tests
# --------------------------------------------------------------------------- #


def test_normalize_standard_wazuh_alert() -> None:
    alert = normalize_for_ingestion(standard_hit())
    assert alert.wazuh_alert_id == "1700000000.111"
    assert alert.rule_id == "5710"
    assert alert.rule_level == 10
    assert alert.source_ip == "203.0.113.50"
    assert alert.destination_ip == "192.168.56.10"
    assert alert.source_port == 51000
    assert alert.destination_port == 22
    assert alert.protocol == "tcp"
    assert alert.agent_name == "ubuntu-agent"
    assert alert.manager_name == "wazuh-manager"
    assert alert.decoder_name == "sshd"
    assert alert.source_type == "wazuh"
    assert alert.rule_groups == ["syslog", "sshd", "authentication_failures"]
    assert alert.alert_timestamp == datetime(2026, 12, 9, 10, 11, 12, 123000, tzinfo=UTC)


def test_normalize_suricata_alert() -> None:
    alert = normalize_for_ingestion(suricata_hit())
    assert alert.source_type == "suricata"
    assert alert.source_ip == "198.51.100.7"
    assert alert.destination_ip == "192.168.56.10"
    assert alert.source_port == 44321
    assert alert.destination_port == 80
    assert alert.protocol == "tcp"
    assert alert.alert_category == "Attempted Information Leak"
    assert alert.raw_alert["data"]["alert"]["signature"] == "ET SCAN Nmap UA"


def test_normalize_nginx_alert() -> None:
    alert = normalize_for_ingestion(nginx_hit())
    assert alert.source_type == "nginx"
    assert alert.source_ip == "203.0.113.99"
    assert alert.http_method == "POST"
    assert alert.http_status_code == 401
    assert alert.request_path == "/admin/login?user=admin"


def test_normalize_missing_and_invalid_network_fields_do_not_crash() -> None:
    hit = standard_hit()
    data = hit["_source"]["data"]
    data.pop("dstip")
    data["srcip"] = "not-an-ip"
    data["srcport"] = 70000
    data["dstport"] = 0
    data["protocol"] = "tcp;drop"
    alert = normalize_for_ingestion(hit)
    assert alert.source_ip is None
    assert alert.destination_ip is None
    assert alert.source_port is None
    assert alert.destination_port is None
    assert alert.protocol is None


def test_validate_ip_and_port_helpers() -> None:
    assert validate_ip("192.0.2.1") == "192.0.2.1"
    assert validate_ip("2001:db8::1") == "2001:db8::1"
    assert validate_ip("[2001:db8::1]") == "2001:db8::1"
    assert validate_ip("999.1.1.1") is None
    assert validate_ip(None) is None
    assert validate_port(22) == 22
    assert validate_port("443") == 443
    assert validate_port(0) is None
    assert validate_port(65536) is None
    assert validate_port("ssh") is None


def test_normalize_ipv6_addresses() -> None:
    hit = standard_hit()
    hit["_source"]["data"]["srcip"] = "2001:db8::10"
    hit["_source"]["data"]["dstip"] = "2001:db8::20"
    alert = normalize_for_ingestion(hit)
    assert alert.source_ip == "2001:db8::10"
    assert alert.destination_ip == "2001:db8::20"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda hit: hit["_source"].pop("@timestamp"),
        lambda hit: hit["_source"].update({"@timestamp": "not-a-date"}),
        lambda hit: hit["_source"].update({"@timestamp": 12345}),
    ],
)
def test_normalize_rejects_missing_or_invalid_timestamps(mutate: Any) -> None:
    hit = standard_hit()
    mutate(hit)
    with pytest.raises(InvalidAlertDocument):
        normalize_for_ingestion(hit)


def test_normalize_missing_nested_objects() -> None:
    hit = standard_hit()
    hit["_source"].pop("agent")
    hit["_source"].pop("manager")
    hit["_source"].pop("decoder")
    alert = normalize_for_ingestion(hit)
    assert alert.agent_name is None
    assert alert.manager_name is None
    assert alert.decoder_name is None
    assert alert.source_type == "wazuh"  # rule groups still identify the source


@pytest.mark.parametrize("bad", ["not-a-dict", 42, None, {"no_source": True}, {"_source": []}])
def test_normalize_rejects_malformed_documents(bad: Any) -> None:
    with pytest.raises(InvalidAlertDocument):
        normalize_for_ingestion(bad)


def test_raw_json_preserved_including_unknown_fields() -> None:
    hit = standard_hit()
    hit["_source"]["data"]["custom_sensor_field"] = {"nested": [1, 2, 3]}
    before = deepcopy(hit["_source"])
    alert = normalize_for_ingestion(hit)
    assert alert.raw_alert == before
    assert alert.raw_alert is not hit["_source"]


# --------------------------------------------------------------------------- #
# Deduplication unit tests
# --------------------------------------------------------------------------- #


def test_fingerprint_fallback_is_deterministic_and_stable() -> None:
    hit = fingerprint_hit()
    first = normalize_for_ingestion(deepcopy(hit))
    second = normalize_for_ingestion(deepcopy(hit))
    assert first.wazuh_alert_id.startswith("fp-")
    assert first.wazuh_alert_id == second.wazuh_alert_id
    assert len(first.wazuh_alert_id) == 3 + 64


def test_fingerprint_distinguishes_distinct_alerts() -> None:
    base = fingerprint_hit()
    changed_log = deepcopy(base)
    changed_log["_source"]["full_log"] = "A different event entirely"
    changed_ts = deepcopy(base)
    changed_ts["_source"]["@timestamp"] = "2026-12-09T10:11:13.123Z"
    assert compute_fingerprint(base["_source"]) != compute_fingerprint(changed_log["_source"])
    assert compute_fingerprint(base["_source"]) != compute_fingerprint(changed_ts["_source"])


def test_stable_id_preferred_over_fingerprint() -> None:
    alert = normalize_for_ingestion(standard_hit("stable-123"))
    assert alert.wazuh_alert_id == "stable-123"
    assert not alert.wazuh_alert_id.startswith("fp-")


def test_unique_in_batch_drops_repeats() -> None:
    one = normalize_for_ingestion(standard_hit("dup-1"))
    two = normalize_for_ingestion(standard_hit("dup-1"))
    three = normalize_for_ingestion(standard_hit("dup-2"))
    unique, duplicates = unique_in_batch([one, two, three])
    assert [a.wazuh_alert_id for a in unique] == ["dup-1", "dup-2"]
    assert duplicates == 1


# --------------------------------------------------------------------------- #
# Scheduler unit tests (no database, no live Wazuh)
# --------------------------------------------------------------------------- #


def test_scheduler_disabled_by_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        wazuh_scheduler, "get_settings", lambda: SimpleNamespace(wazuh_sync_enabled=False)
    )
    assert wazuh_scheduler.start_scheduler() is None


def test_scheduler_not_started_in_testing_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = fake_settings(environment="testing", wazuh_sync_enabled=True)
    monkeypatch.setattr(wazuh_scheduler, "get_settings", lambda: settings)
    assert wazuh_scheduler.start_scheduler() is None


def test_scheduler_starts_and_stops_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = fake_settings(
        environment="development",
        wazuh_sync_enabled=True,
        wazuh_sync_interval_seconds=30,
    )
    monkeypatch.setattr(wazuh_scheduler, "get_settings", lambda: settings)
    # Phase 15: leader lock + tunnel probe are external; stub both and make
    # the immediate first cycle harmless (mocked client/session/sync).
    monkeypatch.setattr(wazuh_scheduler, "_acquire_leader", lambda settings: True)
    monkeypatch.setattr(
        wazuh_scheduler,
        "probe_tunnel",
        lambda settings=None: {
            "checked_at": wazuh_scheduler._now(),
            "manager_configured": True,
            "manager_port_open": True,
            "indexer_configured": True,
            "indexer_port_open": True,
        },
    )
    monkeypatch.setattr(wazuh_scheduler, "WazuhIndexerClient", _DummyClient)
    monkeypatch.setattr(wazuh_scheduler, "SessionLocal", _dummy_session)
    monkeypatch.setattr(
        wazuh_service,
        "sync_wazuh_alerts",
        lambda session, **kw: SimpleNamespace(fetched=0, created=0, duplicates=0),
    )

    async def run() -> None:
        task = wazuh_scheduler.start_scheduler()
        assert task is not None
        assert not task.done()
        # Starting again must not create a duplicate task.
        assert wazuh_scheduler.start_scheduler() is task
        await wazuh_scheduler.stop_scheduler()
        assert task.done()

    asyncio.run(run())


class _DummyClient:
    @classmethod
    def from_settings(cls, settings: Any) -> "_DummyClient":
        return cls()

    def __enter__(self) -> "_DummyClient":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


@contextmanager
def _dummy_session() -> Iterator[Any]:
    yield object()


def _patch_scheduler_run(
    monkeypatch: pytest.MonkeyPatch, behavior: Any
) -> list[dict[str, Any]]:
    settings = fake_settings(environment="development", wazuh_sync_enabled=True)
    calls: list[dict[str, Any]] = []

    def fake_sync(session: Any, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return behavior()

    monkeypatch.setattr(wazuh_scheduler, "get_settings", lambda: settings)
    monkeypatch.setattr(
        wazuh_scheduler,
        "probe_tunnel",
        lambda settings=None: {
            "checked_at": wazuh_scheduler._now(),
            "manager_configured": True,
            "manager_port_open": True,
            "indexer_configured": True,
            "indexer_port_open": True,
        },
    )
    monkeypatch.setattr(wazuh_scheduler, "SessionLocal", _dummy_session)
    monkeypatch.setattr(wazuh_scheduler, "WazuhIndexerClient", _DummyClient)
    monkeypatch.setattr(wazuh_service, "sync_wazuh_alerts", fake_sync)
    return calls


def test_scheduled_run_skips_when_ingestion_already_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def conflict() -> Any:
        raise ConflictError("An alert ingestion run is already in progress.")

    calls = _patch_scheduler_run(monkeypatch, conflict)
    wazuh_scheduler._sync_once()  # must not raise
    assert calls and calls[0]["trigger"] == "scheduled"


def test_scheduled_run_survives_wazuh_outage(monkeypatch: pytest.MonkeyPatch) -> None:
    def outage() -> Any:
        raise WazuhError(
            "The Wazuh Indexer reported a server error.",
            category=WazuhErrorCategory.SERVER_ERROR,
        )

    _patch_scheduler_run(monkeypatch, outage)
    wazuh_scheduler._sync_once()  # must not raise


def test_scheduled_run_success_path(monkeypatch: pytest.MonkeyPatch) -> None:
    stats = SimpleNamespace(fetched=3, created=2, duplicates=1)
    _patch_scheduler_run(monkeypatch, lambda: stats)
    wazuh_scheduler._sync_once()  # must not raise


# --------------------------------------------------------------------------- #
# PostgreSQL / API integration tests (require TEST_DATABASE_URL)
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
def ingestion_engine() -> Iterator[Engine]:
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
def db_session(ingestion_engine: Engine) -> Iterator[Session]:
    connection = ingestion_engine.connect()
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
        ("phase5-admin", "administrator"),
        ("phase5-analyst", "analyst"),
        ("phase5-operator", "operator"),
        ("phase5-viewer", "viewer"),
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


class PagingIndexer:
    """Fake indexer that honours limit/offset like the real client."""

    def __init__(self, hits: list[dict[str, Any]] | None = None) -> None:
        self.hits = hits or []
        self.calls: list[dict[str, Any]] = []

    def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
        self.calls.append(kwargs)
        limit = int(kwargs.get("limit", 100))
        offset = int(kwargs.get("offset", 0))
        return len(self.hits), self.hits[offset : offset + limit]


@pytest.fixture()
def ingest_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    settings = fake_settings()
    monkeypatch.setattr(wazuh_service, "get_settings", lambda: settings)
    from app.services.alert_ingestion import ingestion_service

    monkeypatch.setattr(ingestion_service, "get_settings", lambda: settings)
    return settings


@pytest.fixture()
def fake_indexer() -> PagingIndexer:
    return PagingIndexer()


@pytest.fixture()
def api(
    db_session: Session,
    fake_indexer: PagingIndexer,
    ingest_settings: Settings,
) -> Iterator[TestClient]:
    from app.main import app

    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_indexer_client] = lambda: fake_indexer
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


def test_ingest_inserts_dedupes_and_persists_statistics(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    fake_indexer: PagingIndexer,
) -> None:
    malformed = standard_hit("bad-1")
    malformed["_source"].pop("rule")
    fake_indexer.hits = [
        standard_hit("p5-std"),
        suricata_hit("p5-suricata"),
        nginx_hit("p5-nginx"),
        fingerprint_hit(),
        malformed,
    ]
    headers = auth_header(users["operator"])

    first = api.post("/api/alerts/ingest", headers=headers, json={"lookback_minutes": 60})
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["fetched"] == 5
    assert body["inserted"] == 4
    assert body["invalid"] == 1
    assert body["duplicates"] == 0
    assert body["processed"] == 4

    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Alert)) == 4
    stored = {
        a.wazuh_alert_id: a
        for a in db_session.scalars(select(Alert)).all()
    }
    assert stored["p5-suricata"].source_type == "suricata"
    assert stored["p5-suricata"].alert_category == "Attempted Information Leak"
    assert stored["p5-nginx"].source_type == "nginx"
    assert stored["p5-nginx"].http_status_code == 401
    assert any(key and key.startswith("fp-") for key in stored)

    # Repeating the same ingestion is idempotent.
    second = api.post("/api/alerts/ingest", headers=headers, json={"lookback_minutes": 60})
    assert second.status_code == 200
    assert second.json()["inserted"] == 0
    assert second.json()["duplicates"] == 4
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Alert)) == 4

    # Statistics were persisted to system_status and are exposed via the API.
    row = db_session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == "wazuh-alert-ingestion")
    )
    assert row is not None and row.details is not None
    assert row.details["status"] == "completed"
    assert row.details["last_successful_sync_at"]

    status = api.get("/api/alerts/ingestion/status", headers=auth_header(users["analyst"]))
    assert status.status_code == 200
    payload = status.json()
    assert payload["status"] == "completed"
    assert payload["running"] is False
    assert payload["duplicates"] == 4
    assert payload["last_successful_sync_at"] is not None


def test_ingest_batch_pagination_commits_per_page(
    db_session: Session, ingest_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import Settings as _Settings

    settings = fake_settings(wazuh_sync_page_size=2, wazuh_max_alerts_per_sync=10)
    monkeypatch.setattr(wazuh_service, "get_settings", lambda: settings)
    from app.services.alert_ingestion import ingestion_service

    monkeypatch.setattr(ingestion_service, "get_settings", lambda: settings)
    indexer = PagingIndexer(
        [standard_hit(f"batch-{i}", level=5) for i in range(3)]
    )
    stats = run_ingestion(db_session, indexer_client=indexer, settings=settings)  # type: ignore[arg-type]
    assert stats.fetched == 3
    assert stats.inserted == 3
    assert stats.pages == 2
    assert len(indexer.calls) == 2

    again = run_ingestion(db_session, indexer_client=indexer, settings=settings)  # type: ignore[arg-type]
    assert again.inserted == 0
    assert again.duplicates == 3
    assert isinstance(ingest_settings, _Settings)


def test_ingest_rejects_overlapping_run(
    db_session: Session, ingest_settings: Settings
) -> None:
    indexer = PagingIndexer([standard_hit("overlap-1")])
    assert INGESTION_LOCK.acquire(blocking=False) is True
    try:
        with pytest.raises(ConflictError):
            run_ingestion(db_session, indexer_client=indexer, settings=ingest_settings)  # type: ignore[arg-type]
    finally:
        INGESTION_LOCK.release()
    assert get_ingestion_status(db_session).running is False


def test_list_alerts_filters_pagination_and_counts(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    fake_indexer: PagingIndexer,
    ingest_settings: Settings,
) -> None:
    fake_indexer.hits = [
        standard_hit("list-std", level=10),
        suricata_hit("list-suricata"),
        nginx_hit("list-nginx"),
    ]
    seeded = run_ingestion(
        db_session, indexer_client=fake_indexer, settings=ingest_settings  # type: ignore[arg-type]
    )
    assert seeded.inserted == 3
    triaged = db_session.scalar(select(Alert).where(Alert.wazuh_alert_id == "list-std"))
    assert triaged is not None
    triaged.status = "triaged"
    db_session.flush()

    headers = auth_header(users["viewer"])
    listing = api.get("/api/alerts", headers=headers)
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["total"] == 3
    assert body["severity_counts"] == {"critical": 1, "high": 1, "medium": 1, "low": 0}
    assert all("raw_alert" not in item for item in body["items"])
    by_id = {item["wazuh_alert_id"]: item for item in body["items"]}
    assert by_id["list-suricata"]["severity"] == "critical"
    assert by_id["list-suricata"]["source_type"] == "suricata"
    assert by_id["list-nginx"]["http_status_code"] == 401

    filtered = api.get(
        "/api/alerts", headers=headers, params={"source_type": "suricata"}
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["wazuh_alert_id"] == "list-suricata"

    by_ip = api.get(
        "/api/alerts", headers=headers, params={"source_ip": "203.0.113.50"}
    ).json()
    assert [i["wazuh_alert_id"] for i in by_ip["items"]] == ["list-std"]

    by_status = api.get(
        "/api/alerts", headers=headers, params={"status": "triaged"}
    ).json()
    assert by_status["total"] == 1

    by_level = api.get(
        "/api/alerts", headers=headers, params={"rule_level_min": 12}
    ).json()
    assert [i["wazuh_alert_id"] for i in by_level["items"]] == ["list-suricata"]
    # Severity counts ignore the level filter itself.
    assert by_level["severity_counts"]["critical"] == 1

    page_two = api.get(
        "/api/alerts",
        headers=headers,
        params={"page": 2, "page_size": 2, "sort_order": "asc"},
    ).json()
    assert page_two["total"] == 3
    assert page_two["pages"] == 2
    assert len(page_two["items"]) == 1


def test_alert_detail_by_uuid_and_wazuh_id(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    fake_indexer: PagingIndexer,
    ingest_settings: Settings,
) -> None:
    fake_indexer.hits = [standard_hit("detail-1")]
    run_ingestion(db_session, indexer_client=fake_indexer, settings=ingest_settings)  # type: ignore[arg-type]
    stored = db_session.scalar(select(Alert).where(Alert.wazuh_alert_id == "detail-1"))
    assert stored is not None
    headers = auth_header(users["analyst"])

    by_uuid = api.get(f"/api/alerts/{stored.id}", headers=headers)
    assert by_uuid.status_code == 200
    assert by_uuid.json()["raw_alert"] == standard_hit("detail-1")["_source"]

    by_wazuh = api.get("/api/alerts/detail-1", headers=headers)
    assert by_wazuh.status_code == 200
    assert by_wazuh.json()["id"] == by_uuid.json()["id"]

    missing = api.get("/api/alerts/does-not-exist", headers=headers)
    assert missing.status_code == 404


def test_alerts_api_authentication_and_validation(
    api: TestClient, users: dict[str, User]
) -> None:
    assert api.get("/api/alerts").status_code == 401
    assert api.get("/api/alerts/ingestion/status").status_code == 401
    assert api.post("/api/alerts/ingest", json={}).status_code == 401

    headers = auth_header(users["viewer"])
    assert api.get("/api/alerts", headers=headers, params={"source_ip": "nope"}).status_code == 422
    assert (
        api.get(
            "/api/alerts",
            headers=headers,
            params={"start_time": "2026-12-09T10:00:00"},
        ).status_code
        == 422
    )
    assert api.get("/api/alerts", headers=headers, params={"page_size": 1001}).status_code == 422
    assert (
        api.get(
            "/api/alerts",
            headers=headers,
            params={"rule_level_min": 10, "rule_level_max": 5},
        ).status_code
        == 422
    )


def test_alerts_search_and_rule_ids_filters(
    api: TestClient,
    users: dict[str, User],
    fake_indexer: PagingIndexer,
) -> None:
    fake_indexer.hits = [
        standard_hit("flt-std"),
        suricata_hit("flt-suricata"),
        nginx_hit("flt-nginx"),
    ]
    headers = auth_header(users["operator"])
    assert api.post("/api/alerts/ingest", headers=headers, json={"lookback_minutes": 60}).status_code == 200

    by_search = api.get("/api/alerts", headers=headers, params={"search": "brute force"})
    assert by_search.status_code == 200, by_search.text
    assert by_search.json()["total"] >= 1
    assert all("brute force" in item["rule_description"].lower() for item in by_search.json()["items"])

    by_ip_text = api.get("/api/alerts", headers=headers, params={"search": "203.0.113.50"})
    assert by_ip_text.status_code == 200
    assert {item["rule_id"] for item in by_ip_text.json()["items"]} == {"5710"}

    by_rule_ids = api.get("/api/alerts", headers=headers, params={"rule_ids": "5710,86601"})
    assert by_rule_ids.status_code == 200
    assert {item["rule_id"] for item in by_rule_ids.json()["items"]} == {"5710", "86601"}

    bad_ids = api.get("/api/alerts", headers=headers, params={"rule_ids": "abc"})
    assert bad_ids.status_code == 422


def test_alert_status_update_rbac_and_persistence(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    fake_indexer: PagingIndexer,
) -> None:
    fake_indexer.hits = [standard_hit("status-std")]
    operator_headers = auth_header(users["operator"])
    assert api.post("/api/alerts/ingest", headers=operator_headers, json={"lookback_minutes": 60}).status_code == 200
    alert = db_session.scalar(select(Alert).where(Alert.wazuh_alert_id == "status-std"))
    assert alert is not None
    alert_path = f"/api/alerts/{alert.id}/status"

    viewer = api.patch(alert_path, headers=auth_header(users["viewer"]), json={"status": "triaged"})
    assert viewer.status_code == 403

    analyst = api.patch(alert_path, headers=auth_header(users["analyst"]), json={"status": "triaged"})
    assert analyst.status_code == 200, analyst.text
    assert analyst.json()["status"] == "triaged"

    detail = api.get(f"/api/alerts/{alert.id}", headers=operator_headers)
    assert detail.status_code == 200
    assert detail.json()["status"] == "triaged"

    invalid = api.patch(alert_path, headers=operator_headers, json={"status": "banana"})
    assert invalid.status_code == 422

    missing = api.patch(
        "/api/alerts/00000000-0000-0000-0000-000000000000/status",
        headers=operator_headers,
        json={"status": "closed"},
    )
    assert missing.status_code == 404


def test_ingest_rbac_operator_and_admin_only(
    api: TestClient, users: dict[str, User], fake_indexer: PagingIndexer
) -> None:
    fake_indexer.hits = [standard_hit("rbac-1")]
    for role in ("analyst", "viewer"):
        denied = api.post(
            "/api/alerts/ingest", headers=auth_header(users[role]), json={}
        )
        assert denied.status_code == 403, role

    allowed = api.post(
        "/api/alerts/ingest", headers=auth_header(users["administrator"]), json={}
    )
    assert allowed.status_code == 200
    assert allowed.json()["inserted"] == 1


def test_unique_constraint_on_wazuh_alert_id(db_session: Session) -> None:
    values = dict(
        wazuh_alert_id="uq-1",
        rule_id="5710",
        rule_level=5,
        rule_description="test",
        alert_timestamp=datetime.now(UTC),
        raw_alert={},
    )
    db_session.add(Alert(**values))
    db_session.flush()
    with pytest.raises(IntegrityError):
        with db_session.begin_nested():
            db_session.add(Alert(**values))
            db_session.flush()
