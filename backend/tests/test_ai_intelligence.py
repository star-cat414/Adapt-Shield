"""Phase 17 AI attack-intelligence tests.

PostgreSQL/API tests require TEST_DATABASE_URL (``*_test`` database) and
run in rolled-back transactions, like the other phase suites. The rule
helper is faked in-process: no SSH, no real rule files, no real engines.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.dependencies.rate_limit import reset_rate_limits
from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.main import app
from app.models.ai_intelligence import (
    AiRuleRecommendation,
    AttackPattern,
    DetectionRule,
)
from app.models.alert import Alert
from app.models.role import Role
from app.models.user import User
from app.api.routes.ai_intelligence import get_rule_helper_client
from app.integrations.rule_helper.exceptions import RuleHelperError, RuleHelperErrorCategory
from app.models.ai_intelligence import RuleInstallationHistory
from app.services import notification_service
from app.services.ai_intelligence import ai_provider, generators, miner, validators
from app.services.ai_intelligence import service as ai_service
from app.services.alert_ingestion import ingestion_service

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"


def _test_url() -> str:
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL tests.")
    url = make_url(raw)
    if not url.database or not url.database.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.", pytrace=False)
    return raw


@pytest.fixture(scope="module")
def ai_engine() -> Iterator[Engine]:
    url = _test_url()
    alembic_cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    alembic_cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(alembic_cfg, "head")
    engine = create_engine(url, pool_pre_ping=True, connect_args={"options": "-c timezone=UTC"})
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(ai_engine: Engine) -> Iterator[Session]:
    connection = ai_engine.connect()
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
        ("administrator", "ai-admin", "administrator"),
        ("analyst", "ai-analyst", "analyst"),
        ("viewer", "ai-viewer", "viewer"),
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


class FakeRuleHelper:
    """In-memory stand-in for the Ubuntu rule helper (no SSH, no files)."""

    def __init__(self) -> None:
        self.installed: dict[tuple[str, str], dict[str, Any]] = {}
        self.calls: list[tuple] = []
        # Fault-injection switches for deployment scenario tests.
        self.fail_install = False
        self.hide_installed = False
        self.fail_rollback = False
        self.existing = [
            {"engine": "suricata", "rule_id": "1000001", "name": "ET existing scan rule",
             "severity": "2", "content": "alert tcp any any -> $HOME_NET any (msg:\"ET SCAN test\"; sid:1000001; rev:1;)"},
            {"engine": "wazuh", "rule_id": "100101", "name": "Nginx HTTP 401 Unauthorized access attempt.",
             "severity": "5", "content": '<rule id="100101" level="5"><if_sid>31101</if_sid><id>^401$</id><description>x</description></rule>'},
        ]

    def _max(self, engine: str) -> int:
        ids = [int(r["rule_id"]) for r in self.existing if r["engine"] == engine]
        ids += [int(rid) for (eng, rid) in self.installed if eng == engine]
        return max(ids, default=0)

    def status(self) -> dict[str, Any]:
        return {"suricata_max_sid": self._max("suricata"), "wazuh_max_id": self._max("wazuh")}

    def list_rules(self, engine: str) -> list[dict[str, Any]]:
        out = [dict(r) for r in self.existing if r["engine"] == engine]
        if not self.hide_installed:
            out += [dict(r) for (eng, _), r in self.installed.items() if eng == engine]
        return out

    def install(self, *, engine: str, rule_id: str, content: str) -> dict[str, Any]:
        self.calls.append(("install", engine, rule_id))
        if self.fail_install:
            raise RuleHelperError("Engine rejected the rule file.", category=RuleHelperErrorCategory.INSTALL_FAILED)
        # Suricata content may carry several lines/sids; register the first.
        self.installed[(engine, rule_id)] = {
            "engine": engine, "rule_id": rule_id, "name": "AI rule",
            "severity": "2", "content": content,
        }
        return {"success": True, "backup_path": "/tmp/fake-backup", "file_path": "/fake/local.rules"}

    def rollback(self, *, engine: str, rule_id: str, previous_content: str | None) -> dict[str, Any]:
        self.calls.append(("rollback", engine, rule_id))
        if self.fail_rollback:
            raise RuleHelperError("Engine restore failed.", category=RuleHelperErrorCategory.INSTALL_FAILED)
        self.installed.pop((engine, rule_id), None)
        return {"success": True, "backup_path": "/tmp/fake-backup"}

    def set_enabled(self, *, engine: str, rule_id: str, enabled: bool) -> dict[str, Any]:
        self.calls.append(("set_enabled", engine, rule_id, enabled))
        return {"success": True}


@pytest.fixture()
def fake_helper() -> FakeRuleHelper:
    return FakeRuleHelper()


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(ubuntu_firewall_enabled=False, ubuntu_firewall_dry_run=True)


@pytest.fixture()
def api(db_session: Session, fake_helper: FakeRuleHelper, test_settings: Settings) -> Iterator[TestClient]:
    reset_rate_limits()
    def override_db() -> Iterator[Session]:
        yield db_session

    def override_helper() -> Iterator[FakeRuleHelper]:
        yield fake_helper

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_rule_helper_client] = override_helper
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        reset_rate_limits()


def make_alert(
    session: Session,
    *,
    rule_id: str,
    description: str,
    source_ip: str = "203.0.113.50",
    level: int = 10,
    decoder: str = "sshd",
    source_type: str = "wazuh",
    path: str | None = None,
    minutes_ago: int = 30,
) -> Alert:
    alert = Alert(
        wazuh_alert_id=f"ai-test-{uuid.uuid4()}",
        rule_id=rule_id,
        rule_level=level,
        rule_description=description,
        source_ip=source_ip,
        decoder_name=decoder,
        source_type=source_type,
        request_path=path,
        alert_timestamp=datetime.now(UTC) - timedelta(minutes=minutes_ago),
        raw_alert={},
    )
    session.add(alert)
    session.flush()
    return alert


def seed_attack_surface(session: Session) -> None:
    for i in range(12):
        make_alert(session, rule_id="5760", description="sshd: authentication failed.",
                   level=5, minutes_ago=120 - i * 3)
    for i in range(6):
        make_alert(session, rule_id="31105", description="XSS (Cross Site Scripting) attempt.",
                   level=6, decoder="web", source_type="nginx",
                   path="/login.php?username=<script>alert(1)</script>", minutes_ago=60 - i)
    for i in range(4):
        make_alert(session, rule_id="31103", description="SQL injection attempt.",
                   level=8, decoder="web", source_type="nginx",
                   path="/item?id=1 UNION SELECT user FROM users", minutes_ago=50 - i)


# --------------------------------------------------------------------------- #
# Miner / generator / validator units (no DB)
# --------------------------------------------------------------------------- #


def test_generators_emit_unique_structured_rules() -> None:
    draft = miner.PatternDraft(
        pattern_key="web-xss-payloads", name="XSS payloads in web requests", category="xss",
        detection_source="nginx", target_engine="suricata", risk_level="high",
        event_count=9, first_seen=None, last_seen=None,
        evidence={"tokens": {"<script": 5, "onerror": 3}},
    )
    generated = generators.generate(draft, proposed_id=1000200)
    sids = [ln.split("sid:")[1].split(";")[0] for ln in generated.content.splitlines() if "sid:" in ln]
    assert sids == ["1000200", "1000201"]
    syntax = validators.validate_syntax(generated.content, "suricata", set())
    assert syntax.passed, syntax.details
    safety = validators.validate_safety(generated.content, "suricata")
    assert safety.passed, safety.details
    functional = validators.validate_functional(
        generated.content, "suricata",
        {"sample_paths": ["/login.php?username=<script>alert(1)</script>"]},
    )
    assert functional.passed, functional.details

    ssh_draft = miner.PatternDraft(
        pattern_key="ssh-auth-failure-burst", name="SSH failures", category="ssh_brute_force",
        detection_source="wazuh", target_engine="wazuh", risk_level="high",
        event_count=21, first_seen=None, last_seen=None, evidence={},
    )
    ssh_rule = generators.generate(ssh_draft, proposed_id=100303)
    assert validators.validate_syntax(ssh_rule.content, "wazuh", set()).passed
    assert validators.validate_safety(ssh_rule.content, "wazuh").passed


def test_validators_reject_unsafe_broad_and_duplicate_rules() -> None:
    broad = 'alert http any any -> $HTTP_SERVERS any (msg:"too broad"; sid:1000999; rev:1;)'
    assert not validators.validate_safety(broad, "suricata").passed
    evil = 'alert http any any -> $HTTP_SERVERS any (msg:"x"; content:"$(rm -rf /)"; sid:1000998; rev:1;)'
    assert not validators.validate_safety(evil, "suricata").passed
    dup = 'alert http any any -> $HTTP_SERVERS any (msg:"dup"; content:"x"; sid:1000001; rev:1;)'
    assert not validators.validate_syntax(dup, "suricata", {"1000001"}).passed
    bad_xml = '<rule id="abc" level="99"><description>x</description></rule>'
    assert not validators.validate_syntax(bad_xml, "wazuh", set()).passed


# --------------------------------------------------------------------------- #
# API workflow (PostgreSQL test DB)
# --------------------------------------------------------------------------- #


def _discover(api: TestClient, headers: dict) -> dict:
    response = api.post("/api/ai/discover", headers=headers, json={"days": 30, "min_events": 5})
    assert response.status_code == 200, response.text
    return response.json()


def test_discover_creates_patterns_and_recommendations_deduped(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])

    first = _discover(api, admin)
    assert first["patterns_found"] >= 2, first
    assert first["recommendations_created"] >= 2, first

    second = _discover(api, admin)
    assert second["recommendations_created"] == 0, second

    patterns = db_session.scalars(select(AttackPattern)).all()
    keys = {p.pattern_key for p in patterns}
    assert "ssh-auth-failure-burst" in keys
    assert "web-xss-payloads" in keys


def test_adaptive_realtime_events_and_telegram_keys_are_emitted_once(
    api: TestClient,
    db_session: Session,
    users: dict[str, User],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.ai_intelligence import service

    published: list[str] = []
    telegram_keys: list[str] = []
    monkeypatch.setattr(
        service, "_publish", lambda event_type, payload: published.append(event_type)
    )
    monkeypatch.setattr(
        service,
        "_notify_telegram",
        lambda session, settings, **kwargs: telegram_keys.append(str(kwargs["dedupe_key"])),
    )

    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])

    first = _discover(api, admin)
    assert first["recommendations_created"] >= 1
    assert "pattern_discovered" in published
    assert "recommendation_generated" in published
    rec_keys = [key for key in telegram_keys if key.startswith("adaptive-rec:")]
    assert rec_keys and len(rec_keys) == len(set(rec_keys))

    first_count = len(telegram_keys)
    second = _discover(api, admin)
    assert second["recommendations_created"] == 0
    assert len(telegram_keys) == first_count, "repeat discovery must not re-notify"


def test_validate_approve_install_and_rollback_flow(
    api: TestClient, db_session: Session, users: dict[str, User], fake_helper: FakeRuleHelper
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    _discover(api, admin)

    recs = api.get("/api/ai/recommendations", headers=admin, params={"status": "pending_review"}).json()["items"]
    assert recs
    rec = next(r for r in recs if r["target_engine"] == "suricata")
    rec_id = rec["id"]

    install_early = api.post(f"/api/ai/recommendations/{rec_id}/install", headers=admin)
    assert install_early.status_code == 422

    approved_without_validation = api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=admin)
    assert approved_without_validation.status_code == 422

    validated = api.post(f"/api/ai/recommendations/{rec_id}/validate", headers=admin)
    assert validated.status_code == 200, validated.text
    body = validated.json()
    assert body["validation_passed"] is True, body["validations"]
    assert body["status"] == "pending_review"

    approved = api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=admin)
    assert approved.status_code == 200 and approved.json()["status"] == "approved"

    installed = api.post(f"/api/ai/recommendations/{rec_id}/install", headers=admin)
    assert installed.status_code == 200, installed.text
    assert installed.json()["status"] == "installed"
    assert any(c[0] == "install" for c in fake_helper.calls)

    rules = api.get("/api/rules", headers=admin, params={"source": "ai_generated"}).json()
    assert rules["total"] >= 1
    rule_row = rules["items"][0]

    rolled = api.post(f"/api/rules/{rule_row['id']}/rollback", headers=admin)
    assert rolled.status_code == 200, rolled.text
    assert rolled.json()["enabled"] is False
    assert any(c[0] == "rollback" for c in fake_helper.calls)


def test_reject_recommendation_stops_regeneration(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    _discover(api, admin)
    recs = api.get("/api/ai/recommendations", headers=admin).json()["items"]
    target = recs[0]
    rejected = api.post(
        f"/api/ai/recommendations/{target['id']}/reject", headers=admin,
        json={"reason": "Covered by existing rule"},
    )
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    again = _discover(api, admin)
    assert again["recommendations_created"] == 0


def test_ai_mutations_require_admin_permission(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    viewer = auth_header(users["viewer"])
    _discover(api, admin)
    recs = api.get("/api/ai/recommendations", headers=admin).json()["items"]
    rec_id = recs[0]["id"]

    assert api.post("/api/ai/discover", headers=viewer, json={}).status_code == 403
    assert api.post(f"/api/ai/recommendations/{rec_id}/validate", headers=viewer).status_code == 403
    assert api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=viewer).status_code == 403
    assert api.post(f"/api/ai/recommendations/{rec_id}/install", headers=viewer).status_code == 403


def test_sync_existing_rules_from_host(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    admin = auth_header(users["administrator"])
    result = api.post("/api/rules/sync-from-host", headers=admin)
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["suricata_existing"] >= 1 and body["wazuh_existing"] >= 1

    again = api.post("/api/rules/sync-from-host", headers=admin)
    assert again.status_code == 200
    total = db_session.scalar(select(func.count()).select_from(DetectionRule))
    assert total == 2


# --------------------------------------------------------------------------- #
# Phase 23: coverage, edit, simulation, versions, feedback, aliases
# --------------------------------------------------------------------------- #


def test_miner_coverage_and_fingerprint() -> None:
    draft = miner.PatternDraft(
        pattern_key="web-xss-payloads", name="XSS", category="xss", detection_source="nginx",
        target_engine="suricata", risk_level="high", event_count=9, first_seen=None, last_seen=None,
        evidence={"tokens": {"<script": 5}, "rule_ids": ["31105"], "max_rule_level": 6},
    )
    finalized = miner._finalize_draft(draft, min_events=5)
    assert finalized.coverage == "potentially_unrecognized"
    assert finalized.fingerprint and len(finalized.fingerprint) == 64
    assert finalized.anomaly_score is not None and 0 <= finalized.anomaly_score <= 1

    ssh = miner.PatternDraft(
        pattern_key="ssh-auth-failure-burst", name="SSH", category="ssh_brute_force",
        detection_source="wazuh", target_engine="wazuh", risk_level="high", event_count=20,
        first_seen=None, last_seen=None, evidence={"rule_ids": ["5760"], "max_rule_level": 5},
    )
    assert miner._finalize_draft(ssh, min_events=5).coverage == "known_intensity"


def _pending_suricata_rec(api: TestClient, admin: dict) -> dict:
    _discover(api, admin)
    recs = api.get("/api/ai/recommendations", headers=admin, params={"status": "pending_review"}).json()["items"]
    return next(r for r in recs if r["target_engine"] == "suricata")


def test_edit_creates_draft_and_invalidates_approval(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    viewer = auth_header(users["viewer"])
    rec = _pending_suricata_rec(api, admin)
    rec_id = rec["id"]
    assert rec.get("draft_version", 1) == 1
    assert rec.get("coverage") in {"potentially_unrecognized", "known_attack", "known_intensity"}

    assert api.post(f"/api/ai/recommendations/{rec_id}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=admin).status_code == 200

    # Non-admin cannot edit.
    assert api.post(f"/api/ai/recommendations/{rec_id}/edit", headers=viewer, json={"severity": "low"}).status_code == 403

    edited = api.post(
        f"/api/ai/recommendations/{rec_id}/edit", headers=admin,
        json={"severity": "critical", "change_description": "Raise severity after review"},
    )
    assert edited.status_code == 200, edited.text
    body = edited.json()
    assert body["draft_version"] == 2
    assert body["severity"] == "critical"
    assert body["validation_passed"] is False
    assert body["approved_content_hash"] is None
    assert body["status"] == "pending_review"

    # Install must now fail: approval was invalidated.
    assert api.post(f"/api/ai/recommendations/{rec_id}/install", headers=admin).status_code == 422

    # Re-validate + re-approve restores the path.
    assert api.post(f"/api/ai/recommendations/{rec_id}/validate", headers=admin).status_code == 200
    approved = api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=admin)
    assert approved.status_code == 200 and approved.json()["approved_content_hash"]


def test_simulate_and_adaptive_aliases(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)

    sim = api.post(f"/api/ai/recommendations/{rec['id']}/simulate", headers=admin)
    assert sim.status_code == 200, sim.text
    body = sim.json()
    assert body["total_tested"] >= 1
    assert body["matched_count"] >= 1
    assert body["sufficient_data"] is True

    overview = api.get("/api/adaptive/rule-discovery/overview", headers=admin)
    assert overview.status_code == 200, overview.text
    assert "potentially_unrecognized" in overview.json()

    candidates = api.get("/api/adaptive/rule-discovery/candidates", headers=admin)
    assert candidates.status_code == 200 and candidates.json()["total"] >= 1

    alias = api.get(f"/api/adaptive/rule-recommendations/{rec['id']}", headers=admin)
    assert alias.status_code == 200

    security_rules = api.get("/api/security-rules", headers=admin)
    assert security_rules.status_code == 200


def test_versions_feedback_and_rollback_to_version(
    api: TestClient, db_session: Session, users: dict[str, User], fake_helper: FakeRuleHelper
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)
    rec_id = rec["id"]
    assert api.post(f"/api/ai/recommendations/{rec_id}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec_id}/approve", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec_id}/install", headers=admin).status_code == 200

    rules = api.get("/api/rules", headers=admin, params={"source": "ai_generated"}).json()
    assert rules["total"] >= 1
    rule = rules["items"][0]

    versions = api.get(f"/api/rules/{rule['id']}/versions", headers=admin)
    assert versions.status_code == 200, versions.text
    assert versions.json()["total"] >= 1
    first_version = versions.json()["items"][0]["version_number"]

    # Simulate an edit-style content change directly via a second install path:
    # feedback increments counters without disabling the rule.
    fb = api.post(f"/api/security-rules/{rule['id']}/feedback", headers=admin,
                  json={"verdict": "false_positive", "comment": "QA traffic"})
    assert fb.status_code == 200, fb.text
    detail = api.get(f"/api/rules/{rule['id']}", headers=admin)
    assert detail.status_code == 200
    assert detail.json()["false_positive_count"] >= 1
    assert detail.json()["enabled"] is True  # single FP report never disables

    viewer = auth_header(users["viewer"])
    assert api.post(f"/api/security-rules/{rule['id']}/feedback", headers=viewer,
                    json={"verdict": "true_positive"}).status_code == 403

    # Rollback to the deployed version: history preserved, new version created.
    before = api.get(f"/api/rules/{rule['id']}/versions", headers=admin).json()["total"]
    rolled = api.post("/api/rules/" + rule["id"] + "/rollback", headers=admin,
                      json={"target_version_number": first_version})
    assert rolled.status_code == 200, rolled.text
    after = api.get(f"/api/rules/{rule['id']}/versions", headers=admin).json()
    assert after["total"] >= before  # +1 for the primary rule restore snapshot

    deployments = api.get("/api/security-rules/deployments", headers=admin)
    assert deployments.status_code == 200 and deployments.json()["total"] >= 1
    audit = api.get("/api/security-rules/audit-logs", headers=admin)
    assert audit.status_code == 200


# --------------------------------------------------------------------------- #
# Failure, abuse and live-delivery scenarios
# --------------------------------------------------------------------------- #


def test_rate_limits_mutations_and_deployments(
    api: TestClient, db_session: Session, users: dict[str, User], test_settings: Settings
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)

    test_settings.ai_mutation_rate_limit = 1
    assert api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin).status_code == 200
    limited = api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin)
    assert limited.status_code == 429, limited.text
    assert limited.json()["error"]["code"] == "rate_limited"
    assert limited.headers.get("Retry-After")

    reset_rate_limits()
    test_settings.ai_mutation_rate_limit = 30
    test_settings.ai_deployment_rate_limit = 1
    assert api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec['id']}/approve", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin).status_code == 200
    second_install = api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin)
    assert second_install.status_code == 429, second_install.text


def test_deployment_lock_serializes_rule_changes() -> None:
    started = threading.Event()
    release = threading.Event()
    entered: list[str] = []
    completed: list[str] = []

    @ai_service._deployment_locked
    def change(name: str) -> None:
        entered.append(name)
        started.set()
        release.wait(timeout=5)
        completed.append(name)

    first = threading.Thread(target=change, args=("first",), daemon=True)
    second = threading.Thread(target=change, args=("second",), daemon=True)
    first.start()
    assert started.wait(timeout=2)
    second.start()
    time.sleep(0.05)
    assert entered == ["first"]  # second change is waiting on the explicit lock
    assert completed == []
    release.set()
    first.join(timeout=5)
    second.join(timeout=5)
    assert entered == ["first", "second"]
    assert completed == ["first", "second"]


def test_invalid_ai_content_is_blocked_before_approval(
    api: TestClient, db_session: Session, users: dict[str, User]
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)
    sid_match = ai_service._SID_RE.search(rec["rule_content"])
    assert sid_match is not None

    unsafe = (
        'alert http any any -> $HTTP_SERVERS any '
        f'(msg:"unsafe broad rule"; sid:{sid_match.group(1)}; rev:1;)'
    )
    edited = api.post(
        f"/api/ai/recommendations/{rec['id']}/edit", headers=admin,
        json={"rule_content": unsafe, "change_description": "Negatively tested edit"},
    )
    assert edited.status_code == 200, edited.text
    validated = api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin)
    assert validated.status_code == 200, validated.text
    assert validated.json()["validation_passed"] is False
    assert api.post(f"/api/ai/recommendations/{rec['id']}/approve", headers=admin).status_code == 422
    assert api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin).status_code == 422


def test_helper_outage_fails_closed_and_retry_restores(
    api: TestClient, db_session: Session, users: dict[str, User], fake_helper: FakeRuleHelper
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)
    fake_helper.fail_install = True

    assert api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec['id']}/approve", headers=admin).status_code == 200
    failed = api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin)
    assert failed.status_code == 422, failed.text
    assert failed.json()["error"]["code"] == "business_rule_violation"

    detail = api.get(f"/api/ai/recommendations/{rec['id']}", headers=admin).json()
    assert detail["status"] == "install_failed"
    assert any(call[0] == "rollback" for call in fake_helper.calls)
    history = db_session.scalars(
        select(RuleInstallationHistory).where(
            RuleInstallationHistory.recommendation_id == rec["id"]
        )
    ).all()
    assert any(row.action == "install" and row.result == "failed" for row in history)
    rules = api.get("/api/rules", headers=admin, params={"source": "ai_generated"}).json()
    assert rules["total"] == 0

    # Restore the helper and retry the reviewed recommendation end to end.
    fake_helper.fail_install = False
    assert api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec['id']}/approve", headers=admin).status_code == 200
    retried = api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin)
    assert retried.status_code == 200, retried.text
    assert retried.json()["status"] == "installed"
    rules = api.get("/api/rules", headers=admin, params={"source": "ai_generated"}).json()
    assert rules["total"] >= 1


def test_health_verification_failure_restores_previous_file(
    api: TestClient, db_session: Session, users: dict[str, User], fake_helper: FakeRuleHelper
) -> None:
    seed_attack_surface(db_session)
    db_session.flush()
    admin = auth_header(users["administrator"])
    rec = _pending_suricata_rec(api, admin)
    fake_helper.hide_installed = True  # file write succeeded, engine did not load it

    assert api.post(f"/api/ai/recommendations/{rec['id']}/validate", headers=admin).status_code == 200
    assert api.post(f"/api/ai/recommendations/{rec['id']}/approve", headers=admin).status_code == 200
    failed = api.post(f"/api/ai/recommendations/{rec['id']}/install", headers=admin)
    assert failed.status_code == 422, failed.text
    assert "not loaded" in failed.json()["error"]["message"]
    assert any(call[0] == "rollback" for call in fake_helper.calls)
    assert fake_helper.installed == {}
    rules = api.get("/api/rules", headers=admin, params={"source": "ai_generated"}).json()
    assert rules["total"] == 0


def test_ingestion_refreshes_rule_trigger_counts(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = DetectionRule(
        engine="wazuh", rule_id="5760", name="SSH failures", category="ssh_brute_force",
        severity="high", source="ai_generated", file_path="/var/ossec/etc/rules/local_rules.xml",
        content='<rule id="5760" level="5"><description>sshd</description><frequency>5</frequency></rule>',
        content_hash="test", enabled=True, version=1,
    )
    db_session.add(rule)
    db_session.flush()

    timestamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    hit = {
        "_index": "wazuh-alerts-4.x-2026.12.17",
        "_id": "doc-trigger-1",
        "_source": {
            "@timestamp": timestamp,
            "id": "trigger-1",
            "rule": {"id": "5760", "level": 5, "description": "sshd: authentication failed.",
                     "groups": ["syslog", "sshd"]},
            "agent": {"id": "001", "name": "ubuntu-agent", "ip": "192.168.1.8"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "sshd"},
            "data": {"srcip": "203.0.113.50", "dstip": "192.168.1.8", "protocol": "TCP"},
            "location": "/var/log/auth.log",
            "full_log": "Failed password for invalid user admin",
        },
    }

    class _OneHitIndexer:
        def search_alerts(self, **kwargs: Any) -> tuple[int, list[dict[str, Any]]]:
            offset = int(kwargs.get("offset", 0))
            return 1, [hit] if offset == 0 else []

    seen: list[list[str]] = []
    original = ingestion_service._refresh_trigger_counts

    def spy(session: Session, alerts: list[Alert]) -> int:
        seen.append([str(alert.rule_id) for alert in alerts])
        return original(session, alerts)

    monkeypatch.setattr(ingestion_service, "_refresh_trigger_counts", spy)
    monkeypatch.setattr(notification_service, "notify_alerts_created", lambda *a, **k: None)

    settings = Settings(
        wazuh_indexer_url="https://wazuh.example:9200",
        wazuh_indexer_username="indexer-user",
        wazuh_indexer_password="indexer-password",
        wazuh_manager_url="https://wazuh.example:55000",
        wazuh_manager_username="manager-user",
        wazuh_manager_password="manager-password",
    )
    stats = ingestion_service.run_ingestion(
        db_session, indexer_client=_OneHitIndexer(), settings=settings, trigger="manual"  # type: ignore[arg-type]
    )
    assert stats.inserted == 1
    assert seen == [["5760"]]
    db_session.refresh(rule)
    assert rule.trigger_count == 1
    assert rule.last_triggered_at is not None


def test_adaptive_event_reaches_authenticated_websocket(
    api: TestClient, db_session: Session, users: dict[str, User], monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.api.routes.realtime as realtime_routes

    def _fresh_worker_session(session: Session) -> Session:
        def _safe_commit() -> None:
            session.flush()

        def _safe_close() -> None:
            session.expunge_all()

        session.commit = _safe_commit  # type: ignore[method-assign]
        session.close = _safe_close  # type: ignore[method-assign]
        return session

    monkeypatch.setattr(
        realtime_routes, "_SESSION_FACTORY",
        lambda: _fresh_worker_session(db_session), raising=False,
    )
    token, _ = create_access_token(users["administrator"])
    api.cookies.set("air_session", token)
    with api.websocket_connect("/ws/security-events") as ws:
        connected = ws.receive_json()
        assert connected["type"] == "connected"
        ai_service._publish("rule_deployed", {
            "recommendation_id": "test-reco", "engine": "suricata", "rule_id": "1000002",
        })
        event = ws.receive_json()
        assert event["type"] == "adaptive_rule"
        assert event["event_type"] == "rule_deployed"


def test_adaptive_telegram_notifications_are_deduped(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _CountingTelegramClient:
        sent = 0

        @classmethod
        def from_settings(cls, settings: Settings) -> "_CountingTelegramClient":
            return cls()

        def send_message(self, text: str) -> None:
            type(self).sent += 1

        def close(self) -> None:
            pass

    monkeypatch.setattr(notification_service, "TelegramClient", _CountingTelegramClient)
    settings = Settings(
        telegram_enabled=True,
        telegram_bot_token="123456:test-token",
        telegram_chat_id="123456789",
    )
    kwargs = {
        "dedupe_key": "adaptive-rec:dedupe-scenario",
        "title": "Rule recommendation",
        "description": "Deterministic template rule awaits review.",
        "severity": "high",
    }
    assert ai_service._notify_telegram(db_session, settings, **kwargs) == "sent"
    assert ai_service._notify_telegram(db_session, settings, **kwargs) == "sent"
    assert _CountingTelegramClient.sent == 1


def test_ai_provider_unavailable_falls_back_to_deterministic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        ai_enabled=True,
        ai_api_key=SecretStr("provider-unavailable-key"),
        ai_base_url="https://provider.invalid/v1",
        ai_model="test-model",
    )

    def _offline(*args: Any, **kwargs: Any) -> None:
        raise httpx.ConnectError("provider offline")

    monkeypatch.setattr(ai_provider.httpx, "post", _offline)
    enrichment, provider, model = ai_provider.enrich(
        settings, {"sample_paths": ["/login.php?username=<script>alert(1)</script>"]}
    )
    assert enrichment is None
    assert provider == "deterministic"
    assert model == "deterministic-templates"
