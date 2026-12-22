"""Phase 20 response-time / latency monitoring tests.

Probe parsers are unit-tested with real captured ping output. The cycle
test injects fake probes (no network, no DB writes outside the test DB);
overview/history read tests use the rolled-back transaction pattern.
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
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models.latency_measurement import LatencyMeasurement
from app.models.notification import Notification
from app.models.role import Role
from app.models.user import User
from app.services import latency_probes, latency_service
from app.services.latency_probes import HttpTiming, PingResult

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"

WINDOWS_PING = (
    "Pinging 192.168.137.114 with 32 bytes of data:\n"
    "Reply from 192.168.137.114: bytes=32 time<1ms TTL=64\n"
    "Reply from 192.168.137.114: bytes=32 time=1ms TTL=64\n\n"
    "Ping statistics for 192.168.137.114:\n"
    "    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\n"
    "Approximate round trip times in milli-seconds:\n"
    "    Minimum = 0ms, Maximum = 1ms, Average = 0ms\n"
)
UNIX_PING = (
    "PING 192.168.137.114 (192.168.137.114) 56(84) bytes of data.\n"
    "64 bytes from 192.168.137.114: icmp_seq=1 ttl=64 time=0.512 ms\n\n"
    "--- 192.168.137.114 ping statistics ---\n"
    "4 packets transmitted, 4 received, 0% packet loss, time 3002ms\n"
    "rtt min/avg/max/mdev = 0.431/0.612/0.890/0.120 ms\n"
)
UNIX_LOSS = (
    "--- 192.0.2.1 ping statistics ---\n"
    "4 packets transmitted, 0 received, 100% packet loss, time 3000ms\n"
)


def test_parse_windows_ping_output() -> None:
    result = latency_probes.parse_ping_output(WINDOWS_PING)
    assert result is not None
    assert (result.sent, result.received, result.loss_pct) == (4, 4, 0.0)
    assert result.max_ms == 1.0


def test_parse_unix_ping_output() -> None:
    result = latency_probes.parse_ping_output(UNIX_PING)
    assert result is not None
    assert result.avg_ms == 0.612
    assert result.min_ms == 0.431
    assert result.max_ms == 0.890


def test_parse_total_loss_and_garbage() -> None:
    loss = latency_probes.parse_ping_output(UNIX_LOSS)
    assert loss is not None and loss.received == 0 and loss.loss_pct == 100.0
    assert loss.min_ms is None
    assert latency_probes.parse_ping_output("not ping output") is None


def test_classify_status_thresholds() -> None:
    settings = Settings(latency_slow_threshold_ms=200, latency_critical_threshold_ms=500)
    assert latency_service.classify_status(False, None, settings) == "Offline"
    assert latency_service.classify_status(True, None, settings) == "Unknown"
    assert latency_service.classify_status(True, 42, settings) == "Excellent"
    assert latency_service.classify_status(True, 75, settings) == "Good"
    assert latency_service.classify_status(True, 150, settings) == "Moderate"
    assert latency_service.classify_status(True, 320, settings) == "Slow"
    assert latency_service.classify_status(True, 900, settings) == "Critical"


class FakeProbes:
    """Deterministic probe stand-ins recording every call."""

    def __init__(self) -> None:
        self.ping_calls: list[tuple[str, int]] = []
        self.http_calls: list[str] = []
        self.tcp_calls: list[tuple[str, int]] = []

    def run_ping(self, host: str, count: int, *, timeout_per_reply: float = 2.0, overall_timeout: float = 20.0) -> PingResult:
        self.ping_calls.append((host, count))
        return PingResult(sent=count, received=count, loss_pct=0.0, min_ms=0.4, avg_ms=0.9, max_ms=1.6)

    def probe_http(self, url: str, *, timeout: float = 5.0) -> HttpTiming:
        self.http_calls.append(url)
        return HttpTiming(available=True, status_code=200, total_ms=12.5, ttfb_ms=8.0,
                          dns_ms=0.5, connect_ms=1.0, tls_ms=None, error=None)

    def probe_tcp(self, host: str, port: int, *, timeout: float = 2.0):
        self.tcp_calls.append((host, port))
        return True, 1.25, None


def _test_url() -> str:
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL tests.")
    url = make_url(raw)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def latency_engine() -> Iterator[Engine]:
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
def db_session(latency_engine: Engine) -> Iterator[Session]:
    connection = latency_engine.connect()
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
    admin = User(username="latency-admin", email="latency-admin@example.com",
                 hashed_password=hash_password(STRONG_PASSWORD), is_active=True)
    admin.roles = [roles["administrator"]]
    db_session.add(admin)
    db_session.flush()
    return {"administrator": admin}


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "ubuntu_ssh_host": "192.168.137.114",
        "kali_host": "192.168.137.236",
        "latency_slow_threshold_ms": 200,
        "latency_critical_threshold_ms": 500,
        "latency_alert_cooldown_seconds": 0,
        "telegram_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


def test_cycle_persists_real_shaped_rows(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeProbes()
    monkeypatch.setattr(latency_service.latency_probes, "run_ping", fake.run_ping)
    monkeypatch.setattr(latency_service.latency_probes, "probe_http", fake.probe_http)
    monkeypatch.setattr(latency_service.latency_probes, "probe_tcp", fake.probe_tcp)
    monkeypatch.setattr(latency_service, "SessionLocal", lambda: db_session)

    result = latency_service._run_cycle(_settings())
    assert result["targets"] >= 5
    db_session.expire_all()
    rows = db_session.scalars(select(LatencyMeasurement)).all()
    assert len(rows) >= 5
    by_key = {r.target_key: r for r in rows}
    assert by_key["ubuntu-icmp"].available is True
    assert by_key["ubuntu-icmp"].packet_loss_pct == 0.0
    assert by_key["school-http"].http_status_code == 200
    assert by_key["school-http"].ttfb_ms == 8.0
    assert fake.ping_calls and fake.http_calls and fake.tcp_calls


def test_slow_target_creates_notification(
    db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeProbes()

    def slow_http(url: str, *, timeout: float = 5.0) -> HttpTiming:
        return HttpTiming(available=True, status_code=200, total_ms=900.0, ttfb_ms=850.0,
                          dns_ms=None, connect_ms=None, tls_ms=None, error=None)

    monkeypatch.setattr(latency_service.latency_probes, "run_ping", fake.run_ping)
    monkeypatch.setattr(latency_service.latency_probes, "probe_http", slow_http)
    monkeypatch.setattr(latency_service.latency_probes, "probe_tcp", fake.probe_tcp)
    monkeypatch.setattr(latency_service, "SessionLocal", lambda: db_session)
    latency_service._alert_state.clear()
    settings = _settings()

    latency_service._run_cycle(settings)
    db_session.flush()
    notes = db_session.scalars(
        select(Notification).where(Notification.event_type == "latency.threshold_breached")
    ).all()
    assert notes, "slow HTTP targets must raise a deduplicated app notification"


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


def test_latency_endpoints_require_auth_and_return_overview(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    assert api.get("/api/network/latency").status_code == 401
    now = datetime.now(UTC)
    db_session.add_all([
        LatencyMeasurement(target_key="ubuntu-icmp", target="Ubuntu server (ICMP)",
                           probe_type="icmp", available=True, response_ms=1.0,
                           avg_ms=1.0, min_ms=0.5, max_ms=1.5, packet_loss_pct=0.0,
                           measured_at=now),
        LatencyMeasurement(target_key="school-http", target="School portal (HTTP)",
                           probe_type="http", available=True, response_ms=12.0,
                           ttfb_ms=8.0, http_status_code=200, measured_at=now),
    ])
    db_session.flush()

    token, _ = create_access_token(users["administrator"])
    response = api.get("/api/network/latency?hours=1",
                       headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    body = response.json()
    keys = {t["target_key"] for t in body["targets"]}
    assert "ubuntu-icmp" in keys and "school-http" in keys
    ubuntu = next(t for t in body["targets"] if t["target_key"] == "ubuntu-icmp")
    assert ubuntu["status"] == "Excellent"
    assert ubuntu["packet_loss_pct"] == 0.0
    school = next(t for t in body["targets"] if t["target_key"] == "school-http")
    assert school["ttfb_ms"] == 8.0

    history = api.get("/api/network/latency/history?hours=1",
                      headers={"Authorization": f"Bearer {token}"})
    assert history.status_code == 200
    assert len(history.json()) == 2
