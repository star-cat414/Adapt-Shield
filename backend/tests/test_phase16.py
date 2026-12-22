"""Phase 16 tests: VirusTotal reputation, whitelist, Telegram, correlation.

Unit tests run without a database and never make a real network call. The
DB-backed tests follow the existing PostgreSQL integration pattern and are
skipped unless ``TEST_DATABASE_URL`` points at the disposable ``_test`` DB.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import BusinessRuleError
from app.core.permissions import ROLE_PERMISSIONS, Permission, RoleName
from app.integrations.telegram import TelegramClient, TelegramError, TelegramErrorCategory
from app.integrations.virustotal import VirusTotalClient, VirusTotalError, VirusTotalErrorCategory
from app.integrations.virustotal.client import VirusTotalIPReport
from app.models import Alert, Incident, IPWhitelist, ResponseAction
from app.models.enums import DecisionType
from app.models.policy import Policy
from app.services import correlation_service, virustotal_service, whitelist_service
from app.services.notification_service import deliver_telegram_event
from app.services.policy_engine.evaluator import evaluate_by_ref

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_TS = datetime(2026, 12, 10, 9, 0, 0, tzinfo=UTC)


# --------------------------------------------------------------------------- #
# Unit: VirusTotal decision thresholds
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("count", "expected_reputation", "eligible"),
    [
        (0, "low_risk", False),
        (1, "low_risk", False),
        (2, "low_risk", False),
        (3, "malicious", True),
        (4, "malicious", True),
        (10, "malicious", True),
    ],
)
def test_virustotal_threshold_boundaries(
    count: int, expected_reputation: str, eligible: bool
) -> None:
    reputation, is_eligible = virustotal_service.classify(count, 3)
    assert reputation == expected_reputation
    assert is_eligible is eligible


def test_virustotal_threshold_is_configurable() -> None:
    assert virustotal_service.classify(2, 2) == ("malicious", True)
    assert virustotal_service.classify(2, 5) == ("low_risk", False)


def test_disabled_virustotal_is_unknown_and_never_malicious() -> None:
    settings = Settings(virustotal_enabled=False)
    decision = virustotal_service.evaluate_ip(None, "203.0.113.9", settings=settings)
    assert decision.reputation == "unknown"
    assert decision.manual_review is True
    assert decision.eligible_for_review is False
    assert decision.source == "disabled"


def test_virustotal_enabled_requires_api_key() -> None:
    with pytest.raises(ValueError):
        Settings(virustotal_enabled=True, virustotal_api_key="")


def test_telegram_enabled_requires_token_and_chat_id() -> None:
    with pytest.raises(ValueError):
        Settings(telegram_enabled=True, telegram_bot_token="", telegram_chat_id="")
    with pytest.raises(ValueError):
        Settings(telegram_enabled=True, telegram_bot_token="token", telegram_chat_id="")


# --------------------------------------------------------------------------- #
# Unit: VirusTotal HTTP client (mocked transport)
# --------------------------------------------------------------------------- #


def _vt_payload(malicious: int, harmless: int = 60, suspicious: int = 1) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "harmless": harmless,
                    "suspicious": suspicious,
                    "undetected": 5,
                },
                "reputation": -42,
            }
        }
    }


def _vt_client(handler: Any) -> VirusTotalClient:
    return VirusTotalClient(
        base_url="https://www.virustotal.com/api/v3",
        api_key="test-key",
        max_attempts=1,
        transport=httpx.MockTransport(handler),
    )


def test_vt_client_parses_malicious_count() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-apikey"] == "test-key"
        assert request.url.path.endswith("/ip_addresses/203.0.113.9")
        return httpx.Response(200, json=_vt_payload(3))

    with _vt_client(handler) as client:
        report = client.get_ip_report("203.0.113.9")
    assert report.malicious_count == 3
    assert report.harmless_count == 60
    assert report.raw_stats["malicious"] == 3


@pytest.mark.parametrize(
    ("status", "category"),
    [
        (401, VirusTotalErrorCategory.UNAUTHORIZED),
        (403, VirusTotalErrorCategory.UNAUTHORIZED),
        (429, VirusTotalErrorCategory.RATE_LIMITED),
        (500, VirusTotalErrorCategory.API_ERROR),
        (404, VirusTotalErrorCategory.NOT_FOUND),
    ],
)
def test_vt_client_maps_http_errors(status: int, category: VirusTotalErrorCategory) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"error": {"code": "x"}})

    with _vt_client(handler) as client:
        with pytest.raises(VirusTotalError) as exc:
            client.get_ip_report("203.0.113.9")
    assert exc.value.category == category


def test_vt_client_timeout_is_safe() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    with _vt_client(handler) as client:
        with pytest.raises(VirusTotalError) as exc:
            client.get_ip_report("203.0.113.9")
    assert exc.value.category == VirusTotalErrorCategory.TIMEOUT


def test_vt_client_rejects_malformed_payload() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"attributes": {}}})

    with _vt_client(handler) as client:
        with pytest.raises(VirusTotalError) as exc:
            client.get_ip_report("203.0.113.9")
    assert exc.value.category == VirusTotalErrorCategory.INVALID_RESPONSE


def test_vt_client_rejects_negative_counts() -> None:
    payload = _vt_payload(3)
    payload["data"]["attributes"]["last_analysis_stats"]["malicious"] = -1

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with _vt_client(handler) as client:
        with pytest.raises(VirusTotalError):
            client.get_ip_report("203.0.113.9")


# --------------------------------------------------------------------------- #
# Unit: Telegram client (mocked transport) and disabled no-op
# --------------------------------------------------------------------------- #


def test_telegram_disabled_is_a_clean_noop() -> None:
    status = deliver_telegram_event(
        None,  # type: ignore[arg-type]
        dedupe_key="response:test:1",
        title="Test",
        description="Nothing should be sent.",
        severity="high",
        settings=Settings(telegram_enabled=False),
    )
    assert status == "disabled"


def _tg_client(handler: Any) -> TelegramClient:
    return TelegramClient(
        bot_token="123:test-token",
        chat_id="42",
        max_attempts=1,
        transport=httpx.MockTransport(handler),
    )


def test_telegram_client_sends_message() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        return httpx.Response(200, json={"ok": True})

    with _tg_client(handler) as client:
        client.send_message("hello")
    assert "sendMessage" in seen["path"]


@pytest.mark.parametrize(
    ("status", "category"),
    [
        (401, TelegramErrorCategory.UNAUTHORIZED),
        (429, TelegramErrorCategory.RATE_LIMITED),
        (500, TelegramErrorCategory.API_ERROR),
    ],
)
def test_telegram_client_maps_errors(status: int, category: TelegramErrorCategory) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"ok": False})

    with _tg_client(handler) as client:
        with pytest.raises(TelegramError) as exc:
            client.send_message("hello")
    assert exc.value.category == category


# --------------------------------------------------------------------------- #
# Unit: whitelist normalization and correlation disabled default
# --------------------------------------------------------------------------- #


def test_whitelist_normalization_accepts_ip_and_cidr() -> None:
    assert whitelist_service.normalize_entry("203.0.113.9") == ("203.0.113.9", "ip")
    assert whitelist_service.normalize_entry("203.0.113.9/24") == (
        "203.0.113.0/24",
        "cidr",
    )


def test_whitelist_rejects_invalid_value() -> None:
    with pytest.raises(BusinessRuleError):
        whitelist_service.normalize_entry("not-an-ip")


def test_whitelist_permission_only_for_administrator() -> None:
    assert Permission.WHITELIST_MANAGE in ROLE_PERMISSIONS[RoleName.ADMINISTRATOR]
    for role in (RoleName.ANALYST, RoleName.OPERATOR, RoleName.VIEWER):
        assert Permission.WHITELIST_MANAGE not in ROLE_PERMISSIONS[role]
        assert Permission.WHITELIST_READ in ROLE_PERMISSIONS[role]


def test_correlation_disabled_by_default_returns_nothing() -> None:
    settings = Settings(incident_auto_correlation_enabled=False)
    assert correlation_service.correlate_alerts(None, [object()], settings=settings) == []  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# DB-backed tests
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
def phase16_engine() -> Iterator[Engine]:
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
def db_session(phase16_engine: Engine) -> Iterator[Session]:
    connection = phase16_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


def make_alert(db_session: Session, wazuh_id: str, **overrides: Any) -> Alert:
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


def make_policy(db_session: Session, **overrides: Any) -> Policy:
    values: dict[str, Any] = dict(
        name="phase16-policy",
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


def add_whitelist(
    db_session: Session,
    value: str,
    *,
    kind: str,
    is_active: bool = True,
    expires_at: datetime | None = None,
) -> IPWhitelist:
    entry = IPWhitelist(
        value=value,
        kind=kind,
        reason="Phase 16 test entry",
        is_active=is_active,
        expires_at=expires_at,
    )
    db_session.add(entry)
    db_session.flush()
    return entry


def test_whitelist_matches_exact_cidr_and_ignores_inactive(db_session: Session) -> None:
    add_whitelist(db_session, "198.51.100.7", kind="ip")
    add_whitelist(db_session, "198.51.100.0/24", kind="cidr")
    add_whitelist(
        db_session,
        "198.18.0.8",
        kind="ip",
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    add_whitelist(db_session, "198.18.0.9", kind="ip", is_active=False)

    assert whitelist_service.match_ip(db_session, "198.51.100.7").matched is True
    assert whitelist_service.match_ip(db_session, "198.51.100.55").matched is True
    # Expired and inactive entries never suppress.
    assert whitelist_service.match_ip(db_session, "198.18.0.8").matched is False
    assert whitelist_service.match_ip(db_session, "198.18.0.9").matched is False
    assert whitelist_service.match_ip(db_session, "203.0.113.200").matched is False


def test_whitelist_suppresses_policy_decision(db_session: Session) -> None:
    make_policy(db_session)
    alert = make_alert(db_session, "phase16-wl-1")
    add_whitelist(db_session, "203.0.113.66", kind="ip")

    row = evaluate_by_ref(
        db_session,
        alert_ref=alert.wazuh_alert_id,
        settings=Settings(virustotal_enabled=False),
    )
    assert row.decision_type == DecisionType.IGNORE.value
    details = row.evaluation_details or {}
    assert details["whitelist"]["matched"] is True
    assert details["virustotal"]["source"] == "skipped_whitelist"
    assert details.get("intended_action") is None


class StubVirusTotalClient:
    def __init__(self, report: VirusTotalIPReport | None = None, error: Exception | None = None):
        self.report = report
        self.error = error
        self.calls: list[str] = []

    def get_ip_report(self, ip: str) -> VirusTotalIPReport:
        self.calls.append(ip)
        if self.error is not None:
            raise self.error
        assert self.report is not None
        return self.report


def _report(malicious: int) -> VirusTotalIPReport:
    return VirusTotalIPReport(
        ip="203.0.113.66",
        malicious_count=malicious,
        harmless_count=60,
        suspicious_count=1,
        reputation="-10",
        checked_at=datetime.now(UTC),
        raw_stats={"malicious": malicious, "harmless": 60, "suspicious": 1},
    )


def _vt_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = dict(
        virustotal_enabled=True,
        virustotal_api_key="test-only-key",
        virustotal_malicious_threshold=3,
        virustotal_cache_ttl_seconds=3600,
    )
    values.update(overrides)
    return Settings(**values)


def test_virustotal_service_caches_verdict_and_uses_threshold(db_session: Session) -> None:
    client = StubVirusTotalClient(report=_report(3))
    settings = _vt_settings()

    first = virustotal_service.evaluate_ip(
        db_session, "203.0.113.66", settings=settings, client=client
    )
    second = virustotal_service.evaluate_ip(
        db_session, "203.0.113.66", settings=settings, client=client
    )

    assert first.reputation == "malicious"
    assert first.eligible_for_review is True
    assert second.reputation == "malicious"
    assert second.source == "cache"
    assert client.calls == ["203.0.113.66"]  # cache prevented a second call


def test_virustotal_service_below_threshold_is_low_risk(db_session: Session) -> None:
    client = StubVirusTotalClient(report=_report(2))
    decision = virustotal_service.evaluate_ip(
        db_session, "203.0.113.66", settings=_vt_settings(), client=client
    )
    assert decision.reputation == "low_risk"
    assert decision.eligible_for_review is False
    assert decision.manual_review is False


def test_virustotal_service_error_is_unknown_and_manual_review(db_session: Session) -> None:
    client = StubVirusTotalClient(
        error=VirusTotalError(
            "rate limited", category=VirusTotalErrorCategory.RATE_LIMITED
        )
    )
    decision = virustotal_service.evaluate_ip(
        db_session, "203.0.113.66", settings=_vt_settings(), client=client
    )
    assert decision.reputation == "unknown"
    assert decision.eligible_for_review is False
    assert decision.manual_review is True
    assert decision.error_class == "rate_limited"


def _correlation_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = dict(
        incident_auto_correlation_enabled=True,
        incident_correlation_window_seconds=3600,
        incident_correlation_min_alerts=3,
        incident_correlation_severity_threshold=7,
        virustotal_enabled=False,
        telegram_enabled=False,
    )
    values.update(overrides)
    return Settings(**values)


def test_correlation_groups_alerts_without_duplicates_or_response(db_session: Session) -> None:
    settings = _correlation_settings()
    alerts = [
        make_alert(
            db_session,
            f"phase16-corr-{index}",
            alert_timestamp=BASE_TS + timedelta(minutes=index),
        )
        for index in range(3)
    ]

    results = correlation_service.correlate_alerts(db_session, alerts, settings=settings)
    assert len(results) == 1
    assert results[0].created is True
    assert results[0].alert_count == 3

    incident = db_session.scalar(
        select(Incident).where(Incident.correlation_key == results[0].key)
    )
    assert incident is not None
    assert incident.auto_created is True
    assert len(incident.alerts) == 3
    assert incident.correlation_metadata is not None
    assert incident.correlation_metadata["alert_count"] == 3

    # A second pass reuses the open incident instead of creating a duplicate.
    again = correlation_service.correlate_alerts(db_session, alerts, settings=settings)
    assert again[0].incident_id == results[0].incident_id
    assert again[0].created is False
    assert len(
        db_session.scalars(
            select(Incident).where(Incident.correlation_key == results[0].key)
        ).all()
    ) == 1

    # Correlation is grouping only: it never creates a response/firewall action.
    assert (
        db_session.scalars(
            select(ResponseAction).where(ResponseAction.incident_id == incident.id)
        ).all()
        == []
    )


def test_correlation_requires_minimum_alerts(db_session: Session) -> None:
    settings = _correlation_settings()
    alerts = [make_alert(db_session, f"phase16-min-{index}") for index in range(2)]
    assert correlation_service.correlate_alerts(db_session, alerts, settings=settings) == []


def test_correlation_does_not_merge_different_source_ips(db_session: Session) -> None:
    settings = _correlation_settings()
    alerts = [
        make_alert(db_session, "phase16-ip-a", source_ip="203.0.113.10"),
        make_alert(db_session, "phase16-ip-b", source_ip="203.0.113.11"),
        make_alert(db_session, "phase16-ip-c", source_ip="203.0.113.12"),
    ]
    assert correlation_service.correlate_alerts(db_session, alerts, settings=settings) == []
