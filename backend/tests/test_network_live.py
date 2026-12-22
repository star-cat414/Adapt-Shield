"""Phase 18 live network telemetry tests.

Rate math is unit-tested directly; live-snapshot degradation uses a fake
helper client (no SSH). DB-backed analytics tests require
TEST_DATABASE_URL and run in rolled-back transactions.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.integrations.host_metrics.client import NetworkSnapshot
from app.integrations.host_metrics.exceptions import (
    HostMetricsError,
    HostMetricsErrorCategory,
)
from app.main import app
from app.models.alert import Alert
from app.models.role import Role
from app.models.user import User
from app.services import network_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


@pytest.fixture(autouse=True)
def _reset_network_cache() -> Iterator[None]:
    network_service._cache.update({"at": 0.0, "payload": None, "last_good": None, "last_error": None, "samples": {}})
    network_service._ports_cache.update({"at": 0.0, "ports": []})
    yield
    network_service._cache.update({"at": 0.0, "payload": None, "last_good": None, "last_error": None, "samples": {}})


def _iface(rx_bytes: int, tx_bytes: int, rx_packets: int = 1000, tx_packets: int = 2000) -> dict:
    return {
        "name": "enp0s3", "mac": "08:00:27:00:00:01", "mtu": 1500, "operstate": "up",
        "speed_mbps": 1000, "ipv4": "192.168.137.114",
        "rx_bytes": rx_bytes, "rx_packets": rx_packets, "rx_errors": 0, "rx_dropped": 0,
        "tx_bytes": tx_bytes, "tx_packets": tx_packets, "tx_errors": 0, "tx_dropped": 0,
    }


def test_rates_computed_from_counter_deltas() -> None:
    first = network_service._rates([_iface(1_000_000, 2_000_000)], 100.0)
    assert first[0]["rx_mbps"] is None  # no previous sample yet

    second = network_service._rates([_iface(9_000_000, 6_000_000, 2000, 3000)], 110.0)
    # +8,000,000 rx bytes in 10s -> 6.4 Mbps; +4,000,000 tx -> 3.2 Mbps
    assert second[0]["rx_mbps"] == 6.4
    assert second[0]["tx_mbps"] == 3.2
    assert second[0]["rx_pps"] == 100.0
    assert second[0]["utilization_pct"] == 0.6


def test_counter_reset_yields_unknown_rate() -> None:
    network_service._rates([_iface(5_000_000, 5_000_000)], 200.0)
    second = network_service._rates([_iface(10, 10)], 210.0)  # device reset
    assert second[0]["rx_mbps"] is None
    assert second[0]["utilization_pct"] is None


class _FakeSnapshotClient:
    def __init__(self, snapshots: list[NetworkSnapshot] | Exception) -> None:
        self._queue = list(snapshots) if isinstance(snapshots, list) else [snapshots]

    def get_network_snapshot(self) -> NetworkSnapshot:
        item = self._queue.pop(0) if len(self._queue) > 1 else self._queue[0]
        if isinstance(item, Exception):
            raise item
        return item


def _settings() -> Settings:
    return Settings(ubuntu_firewall_dry_run=True, ubuntu_ssh_host="", kali_host="192.0.2.10")


def test_live_snapshot_stale_after_collector_failure(db_session: Session) -> None:
    good = NetworkSnapshot(sampled_at="2026-12-16T00:00:00+00:00",
                           interfaces=[_iface(1_000_000, 1_000_000)], connections=[])
    boom = HostMetricsError("helper down", category=HostMetricsErrorCategory.TIMEOUT)
    fake = _FakeSnapshotClient([good, boom])

    first = network_service.get_live_snapshot(db_session, _settings(), snapshot_client=fake)
    assert first["collector"]["status"] == "ok"
    assert first["stale"] is False

    # Expire the 2s cache by rewinding its timestamp, then fail collection.
    network_service._cache["at"] = 0.0
    second = network_service.get_live_snapshot(db_session, _settings(), snapshot_client=fake)
    assert second["stale"] is True
    assert second["collector"]["status"] == "error"
    assert second["interfaces"], "last good interfaces are retained but marked stale"


# --------------------------------------------------------------------------- #
# DB-backed fixtures (same transactional pattern as other phase suites)
# --------------------------------------------------------------------------- #


def _test_url() -> str:
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL tests.")
    url = make_url(raw)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def net_engine() -> Iterator[Engine]:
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
def db_session(net_engine: Engine) -> Iterator[Session]:
    connection = net_engine.connect()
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
    for key, username, role_name in (("administrator", "net-admin", "administrator"),):
        user = User(username=username, email=f"{username}@example.com",
                    hashed_password=hash_password(STRONG_PASSWORD), is_active=True)
        user.roles = [roles[role_name]]
        db_session.add(user)
        created[key] = user
    db_session.flush()
    return created


def _alert(session: Session, *, src: str, proto: str | None, dport: int | None, minutes_ago: int) -> None:
    session.add(Alert(
        wazuh_alert_id=f"net-test-{uuid.uuid4()}",
        rule_id="100103", rule_level=5, rule_description="Nginx HTTP 404 Not Found request.",
        source_ip=src, destination_ip="192.168.137.114", destination_port=dport,
        protocol=proto, decoder_name="suricata", source_type="suricata",
        alert_timestamp=datetime.now(UTC) - timedelta(minutes=minutes_ago),
        raw_alert={},
    ))


def test_talkers_protocols_timeseries(db_session: Session) -> None:
    for i in range(6):
        _alert(db_session, src="198.51.100.9", proto="tcp", dport=80, minutes_ago=30 + i)
    for i in range(3):
        _alert(db_session, src="198.51.100.9", proto="udp", dport=53, minutes_ago=20 + i)
    for i in range(2):
        _alert(db_session, src="198.51.100.10", proto="tcp", dport=22, minutes_ago=10 + i)
    db_session.flush()

    talkers = network_service.get_talkers(db_session, hours=168, limit=5)
    assert talkers[0]["source_ip"] == "198.51.100.9"
    assert talkers[0]["events"] == 9
    assert talkers[0]["destination_ip"] == "192.168.137.114"

    protocols = {row["label"]: row for row in network_service.get_protocols(db_session, hours=168)}
    assert protocols["HTTP"]["events"] >= 6
    assert protocols["DNS"]["events"] >= 3
    assert protocols["SSH"]["events"] >= 2
    assert protocols["HTTP"]["packets"] is None  # not invented

    series = network_service.get_timeseries(db_session, hours=168)
    assert series and sum(p["total"] for p in series) >= 11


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


def test_live_endpoint_requires_auth(api: TestClient, users: dict[str, User], monkeypatch: pytest.MonkeyPatch) -> None:
    # The route resolves settings inside the service; pin them deterministically.
    monkeypatch.setattr(network_service, "get_settings", lambda: _settings())
    assert api.get("/api/network/live").status_code == 401
    token, _ = create_access_token(users["administrator"])
    response = api.get("/api/network/live", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert "interfaces" in body and "ports" in body and "hosts" in body
    # Kali resolves from settings; its probe result depends on the laber's
    # routing (TEST-NET may be intercepted), so assert wiring, not reachability.
    kali = next(h for h in body["hosts"] if h["key"] == "kali")
    assert kali["ip"] == "192.0.2.10"
    assert kali["status"] in {"Reachable", "Unreachable", "Unknown"}
