"""AI attack-intelligence orchestration (Phase 17).

Flow: stored alerts -> pattern discovery -> deterministic/template rule
generation (optional LLM prose enrichment) -> pending_review recommendation
-> independent validation -> administrator approval -> restricted-helper
installation on the Ubuntu detection engines -> verification + audit.

Nothing here auto-installs or auto-blocks: creation of a recommendation is
the only automatic step, and every mutation requires an explicit,
permission-checked administrator action.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, Callable
from urllib.parse import unquote

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.core.permissions import Permission
from app.integrations.rule_helper.client import RuleHelperClient
from app.integrations.rule_helper.exceptions import RuleHelperError, RuleHelperErrorCategory
from app.integrations.wazuh.normalization import severity_for_level
from app.models.ai_intelligence import (
    AiRuleRecommendation,
    AttackPattern,
    DetectionRule,
    DetectionRuleVersion,
    RuleAnalystFeedback,
    RuleInstallationHistory,
    RuleSimulationResult,
    RuleValidationResult,
)
from app.services.realtime_hub import hub as realtime_hub
from app.models.alert import Alert
from app.models.system_status import SystemStatus
from app.models.user import User
from app.schemas.ai_intelligence import (
    AiOverviewRead,
    DiscoverResult,
    RecommendationDetail,
    SyncResult,
)
from app.services import notification_service
from app.services.ai_intelligence import ai_provider, generators, miner, validators
from app.services.audit_service import record_audit

logger = logging.getLogger("air.ai_intelligence.service")

SURICATA_FILE = "/var/lib/suricata/rules/local.rules"
WAZUH_FILE = "/var/ossec/etc/rules/local_rules.xml"
ENGINE_FILES = {"suricata": SURICATA_FILE, "wazuh": WAZUH_FILE}
_ID_FLOORS = {"suricata": 1_000_000, "wazuh": 100_000}
_SID_RE = re.compile(r"sid:\s*(\d+)")
_WAZUH_ID_RE = re.compile(r'<rule\s+id="(\d+)"')

# Only one helper-backed rule change may run in this API process at a time.
# RBAC, validation and hash pinning still apply; this only removes the race
# where two admin requests deploy/rollback the same file concurrently.
_DEPLOYMENT_LOCK = threading.RLock()


def _deployment_locked(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        with _DEPLOYMENT_LOCK:
            return fn(*args, **kwargs)

    return wrapped


def _content_hash(content: str) -> str:
    return hashlib.sha256((content or "").encode("utf-8")).hexdigest()


def _publish(event_type: str, payload: dict[str, Any]) -> None:
    """Best-effort realtime publish; never fails the mutation."""
    try:
        realtime_hub.publish_sync({"type": "adaptive_rule", "event_type": event_type, "channel": "alerts", **payload})
    except Exception:  # noqa: BLE001
        logger.debug("Adaptive realtime publish failed.", exc_info=True)


def _snapshot_version(
    session: Session, *, actor: User | None, recommendation_id=None, detection_rule_id=None,
    engine: str, rule_id: str, version_number: int, name: str, category: str, severity: str,
    content: str, change_description: str = "", previous_version_id=None,
    approval_status: str = "pending_review", deployment_status: str = "not_deployed",
    validation_results: list | None = None, config: dict | None = None,
) -> DetectionRuleVersion:
    row = DetectionRuleVersion(
        recommendation_id=recommendation_id, detection_rule_id=detection_rule_id,
        engine=engine, rule_id=rule_id, version_number=version_number, name=name,
        category=category, severity=severity, content=content, content_hash=_content_hash(content),
        config=config or {}, change_description=change_description[:512],
        created_by_id=actor.id if actor else None, previous_version_id=previous_version_id,
        approval_status=approval_status, deployment_status=deployment_status,
        validation_results=validation_results or [],
    )
    session.add(row)
    session.flush()
    return row


def _next_rule_version(session: Session, detection_rule_id) -> int:
    current = session.scalar(
        select(func.max(DetectionRuleVersion.version_number)).where(
            DetectionRuleVersion.detection_rule_id == detection_rule_id
        )
    )
    return int(current or 0) + 1


def _audit(session, *, action: str, actor: User, resource_type: str, resource_id: str, details: dict) -> None:
    record_audit(
        session, action=action, resource_type=resource_type,
        resource_id=resource_id, user_id=actor.id, details=details,
    )


def _helper(settings: Settings, helper_client: Any | None):
    """Return (client, owned) — owned clients must be closed by the caller."""
    if helper_client is not None:
        return helper_client, False
    client = RuleHelperClient.from_settings(settings)
    client.connect()
    return client, True


def _host_max_ids(client: Any) -> dict[str, int]:
    try:
        status = client.status()
        return {
            "suricata": int(status.get("suricata_max_sid") or 0),
            "wazuh": int(status.get("wazuh_max_id") or 0),
        }
    except Exception:  # noqa: BLE001 - allocation falls back to DB maxima
        logger.warning("Rule helper status unavailable; using DB rule maxima.", exc_info=True)
        return {"suricata": 0, "wazuh": 0}


def _db_max_id(session: Session, engine: str) -> int:
    rows = session.scalars(
        select(DetectionRule.rule_id).where(DetectionRule.engine == engine)
    ).all()
    numeric = [int(r) for r in rows if str(r).isdigit()]
    return max(numeric, default=0)


def _recommendation_max_id(session: Session, engine: str) -> int:
    """Max rule id already used by recommendations (pending drafts included).

    Pending drafts are not DetectionRule rows yet, so ignoring them made
    every draft in a discovery run reuse the same proposed id/sid.
    """
    rows = session.execute(
        select(AiRuleRecommendation.proposed_rule_id, AiRuleRecommendation.rule_content).where(
            AiRuleRecommendation.target_engine == engine
        )
    ).all()
    pattern = r"sid:(\d+)" if engine == "suricata" else r'id="(\d+)"'
    highest = 0
    for proposed, content in rows:
        if str(proposed).isdigit():
            highest = max(highest, int(proposed))
        for match in re.findall(pattern, content or ""):
            highest = max(highest, int(match))
    return highest


def _allocate_start(session: Session, engine: str, host_max: dict[str, int]) -> int:
    floor = _ID_FLOORS[engine]
    return max(
        floor,
        host_max.get(engine, 0),
        _db_max_id(session, engine),
        _recommendation_max_id(session, engine),
    ) + 1


def _renumber_content(content: str, engine: str, start: int) -> tuple[str, str]:
    """Rewrite rule ids in content to a fresh sequential block from start."""
    if engine == "suricata":
        mapping: dict[str, int] = {}

        def repl(match: re.Match) -> str:
            old = match.group(1)
            if old not in mapping:
                mapping[old] = start + len(mapping)
            return f"sid:{mapping[old]}"

        rewritten = _SID_RE.sub(lambda m: repl(m), content)
        first = str(start)
        return rewritten, first
    match = _WAZUH_ID_RE.search(content)
    if not match:
        return content, str(start)
    rewritten = content[: match.start(1)] + str(start) + content[match.end(1):]
    return rewritten, str(start)


def _record_history(session, *, action, result, actor, recommendation_id=None,
                    detection_rule_id=None, details="", file_path=None, backup_path=None) -> None:
    session.add(RuleInstallationHistory(
        recommendation_id=recommendation_id, detection_rule_id=detection_rule_id,
        action=action, result=result, details=details[:1000],
        file_path=file_path, backup_path=backup_path, actor_id=actor.id if actor else None,
    ))


def _notify_new_recommendation(session, rec: AiRuleRecommendation, actor: User, settings: Settings) -> None:
    notification_service.notify_safely(
        session,
        settings=settings,
        event_type="ai_recommendation.created",
        category="ai_intelligence",
        severity=rec.severity,
        title=f"New {rec.target_engine} rule recommendation",
        description=f"{rec.rule_name} — awaiting review",
        dedupe_key=f"ai-rec:{rec.id}",
        related_entity_type="ai_recommendation",
        related_entity_id=str(rec.id),
        permission=Permission.SYSTEM_SETTINGS_MANAGE,
        exclude_user_ids=[actor.id],
    )


def _notify_telegram(
    session: Session,
    settings: Settings | None,
    *,
    dedupe_key: str,
    title: str,
    description: str,
    severity: str,
) -> str:
    """Best-effort Telegram delivery with a stable dedupe key.

    The delivery ledger is the single source of truth for "already sent"; a
    repeated discovery or deployment attempt never produces a second message.
    """
    return notification_service.deliver_telegram_event(
        session,
        dedupe_key=dedupe_key,
        title=title,
        description=description,
        severity=severity,
        settings=settings,
    )


def discover(
    session: Session,
    actor: User,
    settings: Settings | None = None,
    *,
    days: int = 30,
    min_events: int | None = None,
    helper_client: Any | None = None,
) -> DiscoverResult:
    settings = settings or get_settings()
    threshold = min_events or settings.ai_discovery_min_events
    since = datetime.now(UTC).timestamp() - days * 86400
    analyzed = session.scalar(
        select(func.count(Alert.id)).where(Alert.alert_timestamp >= datetime.fromtimestamp(since, tz=UTC))
    ) or 0

    drafts = miner.discover_drafts(session, days=days, min_events=threshold)
    client, owned = _helper(settings, helper_client)
    created_patterns = 0
    created_recs = 0
    skipped = 0
    try:
        host_max = _host_max_ids(client)
        for draft in drafts:
            pattern = session.scalar(
                select(AttackPattern).where(AttackPattern.pattern_key == draft.pattern_key)
            )
            if pattern is None:
                pattern = AttackPattern(
                    pattern_key=draft.pattern_key, name=draft.name, category=draft.category,
                    detection_source=draft.detection_source, risk_level=draft.risk_level,
                    status="new", event_count=draft.event_count,
                    coverage=draft.coverage, anomaly_score=draft.anomaly_score,
                    fingerprint=draft.fingerprint,
                    first_seen=draft.first_seen, last_seen=draft.last_seen,
                    evidence=draft.evidence,
                )
                session.add(pattern)
                session.flush()
                created_patterns += 1
                _publish("pattern_discovered", {
                    "pattern_id": str(pattern.id),
                    "coverage": pattern.coverage,
                    "risk_level": pattern.risk_level,
                })
                if (
                    pattern.coverage == "potentially_unrecognized"
                    and pattern.risk_level in {"high", "critical"}
                ):
                    _notify_telegram(
                        session, settings,
                        dedupe_key=f"adaptive-pattern:{pattern.id}",
                        title="Potentially unrecognized attack pattern",
                        description=f"{pattern.name} — {pattern.risk_level} risk, {pattern.event_count} supporting events.",
                        severity=pattern.risk_level,
                    )
            else:
                pattern.event_count = draft.event_count
                pattern.first_seen = draft.first_seen or pattern.first_seen
                pattern.last_seen = draft.last_seen or pattern.last_seen
                pattern.risk_level = draft.risk_level
                pattern.coverage = draft.coverage
                pattern.anomaly_score = draft.anomaly_score
                pattern.fingerprint = draft.fingerprint
                pattern.evidence = draft.evidence

            existing_rec = session.scalar(
                select(AiRuleRecommendation.id).where(
                    AiRuleRecommendation.pattern_id == pattern.id,
                    AiRuleRecommendation.fingerprint == draft.fingerprint,
                ).limit(1)
            ) if draft.fingerprint else session.scalar(
                select(AiRuleRecommendation.id).where(
                    AiRuleRecommendation.pattern_id == pattern.id
                ).limit(1)
            )
            covered = session.scalar(
                select(DetectionRule.id).where(
                    DetectionRule.pattern_key == draft.pattern_key,
                    DetectionRule.enabled.is_(True),
                ).limit(1)
            )
            if existing_rec is not None or covered is not None:
                skipped += 1
                continue

            start_id = _allocate_start(session, draft.target_engine, host_max)
            generated = generators.generate(draft, proposed_id=start_id)
            # Renumber guard: ensure generated ids start exactly at start_id.
            content, first_id = _renumber_content(generated.content, draft.target_engine, start_id)

            summary = {
                "pattern_key": draft.pattern_key,
                "name": draft.name,
                "category": draft.category,
                "event_count": draft.event_count,
                "risk_level": draft.risk_level,
                "top_source_ips": draft.evidence.get("top_source_ips", []),
                "sample_paths": draft.evidence.get("sample_paths", []),
                "tokens": draft.evidence.get("tokens", {}),
            }
            enrichment, provider, model = ai_provider.enrich(settings, summary)
            if enrichment is not None:
                generated.description = enrichment.description
                generated.reason = enrichment.reason
                generated.expected_behavior = enrichment.expected_behavior
                generated.false_positive_risks = enrichment.false_positive_risks
                generated.confidence = enrichment.confidence

            rec = AiRuleRecommendation(
                pattern_id=pattern.id,
                proposed_rule_id=first_id,
                rule_name=generated.rule_name,
                target_engine=draft.target_engine,
                attack_category=draft.category,
                severity=generated.severity,
                description=generated.description,
                reason=generated.reason,
                expected_behavior=generated.expected_behavior,
                false_positive_risks=generated.false_positive_risks,
                test_cases=generated.test_cases,
                rule_content=content,
                confidence=generated.confidence,
                ai_model=model,
                ai_provider=provider,
                status="pending_review",
                draft_version=1,
                content_hash=_content_hash(content),
                coverage=draft.coverage,
                anomaly_score=draft.anomaly_score,
                fingerprint=draft.fingerprint,
                response_action="alert_only",
            )
            session.add(rec)
            session.flush()
            _snapshot_version(
                session, actor=actor, recommendation_id=rec.id, engine=rec.target_engine,
                rule_id=rec.proposed_rule_id, version_number=1, name=rec.rule_name,
                category=rec.attack_category, severity=rec.severity, content=content,
                change_description="Initial AI/template recommendation (draft v1).",
                approval_status="pending_review",
                config={"coverage": draft.coverage, "anomaly_score": draft.anomaly_score,
                        "fingerprint": draft.fingerprint, "response_action": "alert_only",
                        "existing_rule_ids": draft.evidence.get("existing_rule_ids", [])},
            )
            pattern.status = "rules_recommended"
            session.flush()
            _notify_new_recommendation(session, rec, actor, settings)
            _notify_telegram(
                session, settings,
                dedupe_key=f"adaptive-rec:{rec.id}",
                title="New rule recommendation awaiting approval",
                description=f"{rec.rule_name} — {rec.target_engine}, {rec.severity} severity. Review in the Approval Center.",
                severity=rec.severity,
            )
            _publish("recommendation_generated", {
                "recommendation_id": str(rec.id),
                "pattern_id": str(pattern.id),
                "engine": rec.target_engine,
            })
            created_recs += 1
    finally:
        if owned:
            client.close()

    status_row = session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == "ai_discovery")
    )
    stats = {
        "analyzed_events": int(analyzed),
        "patterns_found": len(drafts),
        "recommendations_created": created_recs,
        "at": datetime.now(UTC).isoformat(),
    }
    if status_row is None:
        session.add(SystemStatus(component_name="ai_discovery", status="ok", details=stats))
    else:
        status_row.status = "ok"
        status_row.details = stats
        status_row.last_checked = datetime.now(UTC)
    _audit(session, action="ai.discovery.completed", actor=actor,
           resource_type="ai_intelligence", resource_id="discovery",
           details={"analyzed_events": stats["analyzed_events"],
                    "patterns_found": len(drafts),
                    "recommendations_created": created_recs})
    session.commit()
    return DiscoverResult(
        analyzed_events=int(analyzed), patterns_found=len(drafts),
        patterns_created=created_patterns, recommendations_created=created_recs,
        skipped_existing=skipped,
    )


def overview(session: Session) -> AiOverviewRead:
    def count(model, *conds) -> int:
        return int(session.scalar(select(func.count()).select_from(model).where(*conds)) or 0)

    status_row = session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == "ai_discovery")
    )
    analyzed = 0
    last_at = None
    if status_row and isinstance(status_row.details, dict):
        analyzed = int(status_row.details.get("analyzed_events") or 0)
        last_at = status_row.last_checked
    return AiOverviewRead(
        patterns_analyzed=analyzed,
        patterns_total=count(AttackPattern),
        patterns_new=count(AttackPattern, AttackPattern.status == "new"),
        recommendations_total=count(AiRuleRecommendation),
        pending_review=count(AiRuleRecommendation, AiRuleRecommendation.status == "pending_review"),
        approved=count(AiRuleRecommendation, AiRuleRecommendation.status == "approved"),
        rejected=count(AiRuleRecommendation, AiRuleRecommendation.status == "rejected"),
        validation_failed=count(AiRuleRecommendation, AiRuleRecommendation.status == "validation_failed"),
        installed=count(AiRuleRecommendation, AiRuleRecommendation.status == "installed"),
        install_failed=count(AiRuleRecommendation, AiRuleRecommendation.status == "install_failed"),
        last_discovery_at=last_at,
        potentially_unrecognized=count(
            AttackPattern, AttackPattern.coverage == "potentially_unrecognized"
        ),
        active_ai_rules=count(
            DetectionRule, DetectionRule.source == "ai_generated", DetectionRule.enabled.is_(True)
        ),
        disabled_rules=count(
            DetectionRule, DetectionRule.source == "ai_generated", DetectionRule.enabled.is_(False)
        ),
        failed_deployments=count(
            AiRuleRecommendation, AiRuleRecommendation.status == "install_failed"
        ) + int(session.scalar(
            select(func.count()).select_from(RuleInstallationHistory).where(
                RuleInstallationHistory.action == "install", RuleInstallationHistory.result == "failed"
            )
        ) or 0),
        rolled_back_rules=count(
            DetectionRuleVersion, DetectionRuleVersion.deployment_status == "rolled_back"
        ),
        ai_provider_configured=ai_provider.ai_configured(settings := get_settings()),
        ai_provider_label=(
            "openai-compatible" if ai_provider.ai_configured(settings) else "deterministic"
        ),
        ai_model=settings.ai_model.strip() if ai_provider.ai_configured(settings) else "deterministic-templates",
        ai_provider_reachable=ai_provider.provider_reachable(settings),
    )


def _latest_validations(session: Session, rec_id) -> list[RuleValidationResult]:
    rows = session.scalars(
        select(RuleValidationResult)
        .where(RuleValidationResult.recommendation_id == rec_id)
        .order_by(RuleValidationResult.created_at.desc())
    ).all()
    latest: dict[str, RuleValidationResult] = {}
    for row in rows:
        latest.setdefault(row.validator, row)
    return sorted(latest.values(), key=lambda r: r.validator)


def get_recommendation_detail(session: Session, rec_id) -> RecommendationDetail:
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    pattern = session.get(AttackPattern, rec.pattern_id)
    if pattern is None:
        raise NotFoundError("Associated pattern not found.")
    return RecommendationDetail(
        **{field: getattr(rec, field) for field in AiRuleRecommendation.__table__.columns.keys()},
        pattern=pattern,
        validations=_latest_validations(session, rec.id),
    )


def validate_recommendation(session: Session, rec_id, actor: User) -> RecommendationDetail:
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    if rec.status not in {"pending_review", "validation_failed", "install_failed"}:
        raise BusinessRuleError("Only pending recommendations can be validated.")
    pattern = session.get(AttackPattern, rec.pattern_id)
    existing_ids = {
        str(r) for r in session.scalars(
            select(DetectionRule.rule_id).where(DetectionRule.engine == rec.target_engine)
        ).all()
    }
    outcomes = validators.run_all(rec.rule_content, rec.target_engine, existing_ids, pattern.evidence if pattern else {})
    for outcome in outcomes:
        session.add(RuleValidationResult(
            recommendation_id=rec.id, validator=outcome.validator,
            passed=outcome.passed, details=outcome.details,
        ))
    passed = all(o.passed for o in outcomes)
    rec.validation_passed = passed
    rec.content_hash = _content_hash(rec.rule_content)
    rec.status = "pending_review" if passed else "validation_failed"
    _publish("recommendation_validated", {"recommendation_id": str(rec.id), "passed": passed})
    _audit(session, action="ai_recommendation.validated", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id),
           details={"passed": passed, "validators": {o.validator: o.passed for o in outcomes}})
    session.commit()
    return get_recommendation_detail(session, rec.id)


def approve_recommendation(session: Session, rec_id, actor: User) -> AiRuleRecommendation:
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    if rec.status != "pending_review" or not rec.validation_passed:
        raise BusinessRuleError("Run validation and pass it before approving this recommendation.")
    if rec.content_hash and rec.content_hash != _content_hash(rec.rule_content):
        raise BusinessRuleError("Rule content changed after validation. Re-validate before approving.")
    rec.status = "approved"
    rec.approved_content_hash = _content_hash(rec.rule_content)
    rec.content_hash = rec.approved_content_hash
    rec.decided_by_id = actor.id
    rec.decided_at = datetime.now(UTC)
    _publish("recommendation_approved", {"recommendation_id": str(rec.id)})
    _audit(session, action="ai_recommendation.approved", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id), details={})
    session.commit()
    return rec


def reject_recommendation(session: Session, rec_id, actor: User, reason: str | None) -> AiRuleRecommendation:
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    if rec.status not in {"pending_review", "approved", "validation_failed"}:
        raise BusinessRuleError("This recommendation can no longer be rejected.")
    rec.status = "rejected"
    rec.decided_by_id = actor.id
    rec.decided_at = datetime.now(UTC)
    rec.rejection_reason = (reason or "")[:512] or None
    _publish("recommendation_rejected", {"recommendation_id": str(rec.id)})
    _audit(session, action="ai_recommendation.rejected", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id),
           details={"reason": rec.rejection_reason})
    session.commit()
    return rec


def get_pattern_detail(session: Session, pattern_id) -> AttackPattern:
    pattern = session.get(AttackPattern, pattern_id)
    if pattern is None:
        raise NotFoundError("Attack pattern not found.")
    return pattern


def edit_recommendation(session: Session, rec_id, actor: User, payload: Any) -> RecommendationDetail:
    """Create a new draft version; any edit invalidates validation + approval."""
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    if rec.status not in {"pending_review", "approved", "validation_failed", "install_failed"}:
        raise BusinessRuleError("Only pending, approved, validation-failed or install-failed recommendations can be edited.")
    data = payload.model_dump(exclude_unset=True) if hasattr(payload, "model_dump") else dict(payload)
    change_description = str(data.pop("change_description", None) or "Administrator edit.")
    editable_text = ("rule_name", "description", "reason", "expected_behavior", "false_positive_risks")
    meaningful = False
    for field_name in editable_text:
        if field_name in data and data[field_name] is not None:
            if str(getattr(rec, field_name) or "") != str(data[field_name]):
                setattr(rec, field_name, str(data[field_name])[:4000])
                meaningful = True
    if "severity" in data and data["severity"] is not None and data["severity"] != rec.severity:
        rec.severity = data["severity"]
        meaningful = True
    if "response_action" in data and data["response_action"] is not None and data["response_action"] != rec.response_action:
        if data["response_action"] != "alert_only":
            raise BusinessRuleError("Only alert_only response is supported initially; blocking actions require a separate approved helper flow.")
        rec.response_action = data["response_action"]
        meaningful = True
    if "rule_content" in data and data["rule_content"] is not None:
        new_content = str(data["rule_content"])
        if len(new_content.encode("utf-8")) > 8192:
            raise BusinessRuleError("Rule content exceeds the 8192-byte safety limit.")
        if new_content != rec.rule_content:
            rec.rule_content = new_content
            meaningful = True
    if not meaningful:
        return get_recommendation_detail(session, rec.id)
    rec.draft_version = int(rec.draft_version or 1) + 1
    rec.content_hash = _content_hash(rec.rule_content)
    rec.approved_content_hash = None
    rec.validation_passed = False
    rec.decided_by_id = None
    rec.decided_at = None
    rec.status = "pending_review"
    previous = session.scalar(
        select(DetectionRuleVersion.id).where(
            DetectionRuleVersion.recommendation_id == rec.id
        ).order_by(DetectionRuleVersion.version_number.desc()).limit(1)
    )
    snap = _snapshot_version(
        session, actor=actor, recommendation_id=rec.id, detection_rule_id=rec.detection_rule_id,
        engine=rec.target_engine, rule_id=rec.proposed_rule_id, version_number=rec.draft_version,
        name=rec.rule_name, category=rec.attack_category, severity=rec.severity,
        content=rec.rule_content, change_description=change_description,
        previous_version_id=previous, approval_status="pending_review",
        config={"response_action": rec.response_action, "coverage": rec.coverage,
                "fingerprint": rec.fingerprint},
    )
    # Supersede earlier draft snapshots for this recommendation.
    if previous is not None:
        session.execute(
            DetectionRuleVersion.__table__.update()
            .where(DetectionRuleVersion.recommendation_id == rec.id,
                   DetectionRuleVersion.id != snap.id,
                   DetectionRuleVersion.approval_status == "pending_review")
            .values(approval_status="superseded")
        )
    _audit(session, action="ai_recommendation.edited", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id),
           details={"draft_version": rec.draft_version, "change": change_description})
    session.commit()
    _publish("recommendation_edited", {"recommendation_id": str(rec.id), "draft_version": rec.draft_version})
    return get_recommendation_detail(session, rec.id)


def simulate_recommendation(session: Session, rec_id, actor: User, *, days: int = 30) -> RuleSimulationResult:
    """Safe historical simulation: deterministic token/frequency evaluation only."""
    started = time.perf_counter()
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    pattern = session.get(AttackPattern, rec.pattern_id)
    support = int(pattern.event_count or 0) if pattern else 0
    since = datetime.now(UTC) - timedelta(days=days)
    total_limit = 5000
    rows = session.scalars(
        select(Alert).where(Alert.alert_timestamp >= since)
        .order_by(Alert.alert_timestamp.desc()).limit(total_limit)
    ).all()
    total_tested = len(rows)
    matched = 0
    if rec.target_engine == "suricata":
        tokens = [t.lower() for t in validators._suricata_content_tokens(rec.rule_content)]
        threshold_only = "threshold" in rec.rule_content and not tokens
        for alert in rows:
            haystack = " ".join([
                alert.request_path or "", unquote(alert.request_path or ""),
                alert.rule_description or "", str(alert.raw_alert or "")[:2000],
            ]).lower()
            if threshold_only:
                # Benign estimate: no content tokens -> cannot attribute historical
                # packets; treat support-pattern alerts as matched candidates.
                matched += 1 if alert.rule_id == "100104" else 0
            elif any(tok in haystack for tok in tokens):
                matched += 1
    else:
        events = (pattern.evidence or {}).get("sample_events") or [] if pattern else []
        freq_m = re.search(r'frequency="(\d+)"', rec.rule_content)
        freq = int(freq_m.group(1)) if freq_m else 1
        # Bursting sources in stored sample events.
        by_ip: dict[str, int] = {}
        for ev in events:
            by_ip[str(ev.get("srcip"))] = by_ip.get(str(ev.get("srcip")), 0) + 1
        matched = sum(1 for c in by_ip.values() if c >= freq)
        total_tested = max(total_tested, len(events))
    benign_tested = max(total_tested - matched, 0)
    # False-positive candidates: matched alerts outside the supporting pattern
    # sample ids (only computable for suricata token rules with sample ids).
    sample_ids = set((pattern.evidence or {}).get("sample_alert_ids") or []) if pattern else set()
    fp_candidates = 0
    if rec.target_engine == "suricata" and sample_ids:
        tokens = [t.lower() for t in validators._suricata_content_tokens(rec.rule_content)]
        for alert in rows:
            if str(alert.id) in sample_ids:
                continue
            haystack = (alert.request_path or "").lower()
            if any(tok in unquote(haystack) or tok in haystack for tok in tokens):
                fp_candidates += 1
    sufficient = support >= 5 and total_tested >= 5
    coverage_pct = round(matched / support * 100, 2) if sufficient and support else None
    result = RuleSimulationResult(
        recommendation_id=rec.id, total_tested=total_tested, matched_count=matched,
        support_count=support, benign_tested=benign_tested,
        false_positive_candidates=fp_candidates, coverage_pct=coverage_pct,
        processing_ms=round((time.perf_counter() - started) * 1000, 3),
        sufficient_data=sufficient,
        details={
            "note": "Historical token/frequency simulation over stored alerts; not measured precision/recall."
            if sufficient else "Insufficient Data for Reliable Simulation",
            "days": days, "engine": rec.target_engine,
        },
        created_by_id=actor.id if actor else None,
    )
    session.add(result)
    _audit(session, action="ai_recommendation.simulated", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id),
           details={"matched": matched, "total_tested": total_tested, "sufficient": sufficient})
    session.commit()
    session.refresh(result)
    _publish("simulation_completed", {
        "recommendation_id": str(rec.id),
        "simulation_id": str(result.id),
        "sufficient_data": sufficient,
    })
    return result


def list_simulations(session: Session, rec_id) -> list[RuleSimulationResult]:
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    return list(session.scalars(
        select(RuleSimulationResult).where(RuleSimulationResult.recommendation_id == rec.id)
        .order_by(RuleSimulationResult.created_at.desc()).limit(20)
    ).all())


def list_rule_versions(session: Session, rule_db_id) -> list[DetectionRuleVersion]:
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    rows = session.scalars(
        select(DetectionRuleVersion).where(
            (DetectionRuleVersion.detection_rule_id == rule.id)
            | (DetectionRuleVersion.recommendation_id == rule.id)  # never matches; kept explicit below
        ).order_by(DetectionRuleVersion.version_number.asc())
    ).all()
    # Also include recommendation-linked snapshots for this rule's pattern ids.
    rec_ids = session.scalars(
        select(AiRuleRecommendation.id).where(AiRuleRecommendation.detection_rule_id == rule.id)
    ).all()
    if rec_ids:
        extra = session.scalars(
            select(DetectionRuleVersion).where(
                DetectionRuleVersion.recommendation_id.in_(rec_ids),
                DetectionRuleVersion.detection_rule_id.is_(None),
            ).order_by(DetectionRuleVersion.version_number.asc())
        ).all()
        seen = {r.id for r in rows}
        rows = sorted([*rows, *[r for r in extra if r.id not in seen]], key=lambda r: r.version_number)
    return list(rows)


def compare_rule_versions(session: Session, rule_db_id, from_number: int, to_number: int) -> dict[str, Any]:
    versions = {v.version_number: v for v in list_rule_versions(session, rule_db_id)}
    if from_number not in versions or to_number not in versions:
        raise NotFoundError("Requested rule version not found.")
    a, b = versions[from_number], versions[to_number]
    changed = [f for f in ("name", "severity", "category", "content") if getattr(a, f) != getattr(b, f)]
    return a, b, changed  # type: ignore[return-value]


def record_rule_feedback(session: Session, rule_db_id, actor: User, verdict: str, comment: str | None) -> RuleAnalystFeedback:
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    row = RuleAnalystFeedback(
        detection_rule_id=rule.id, analyst_id=actor.id, verdict=verdict,
        comment=(comment or "")[:1000],
    )
    session.add(row)
    if verdict == "true_positive":
        rule.true_positive_count = int(rule.true_positive_count or 0) + 1
    elif verdict == "false_positive":
        rule.false_positive_count = int(rule.false_positive_count or 0) + 1
    _audit(session, action="ai_rule.feedback", actor=actor,
           resource_type="detection_rule", resource_id=str(rule.id),
           details={"verdict": verdict})
    session.commit()
    session.refresh(row)
    return row


def refresh_rule_trigger_counts(session: Session, rule: DetectionRule) -> DetectionRule:
    """Derive trigger stats honestly from stored alerts carrying this rule id."""
    count, first_seen, last_seen = session.execute(
        select(func.count(Alert.id), func.min(Alert.alert_timestamp), func.max(Alert.alert_timestamp))
        .where(Alert.rule_id == rule.rule_id)
    ).one()
    rule.trigger_count = int(count or 0)
    rule.first_triggered_at = first_seen
    rule.last_triggered_at = last_seen
    return rule


def _severity_bucket(engine: str, raw: Any) -> str:
    if engine == "wazuh":
        try:
            return severity_for_level(int(raw))
        except (TypeError, ValueError):
            return "medium"
    return {"1": "high", "2": "medium", "3": "low"}.get(str(raw), "medium")


@_deployment_locked
def install_recommendation(
    session: Session, rec_id, actor: User, settings: Settings | None = None,
    *, helper_client: Any | None = None,
) -> AiRuleRecommendation:
    settings = settings or get_settings()
    rec = session.get(AiRuleRecommendation, rec_id)
    if rec is None:
        raise NotFoundError("Recommendation not found.")
    if rec.status != "approved":
        raise BusinessRuleError("Only approved recommendations can be installed.")
    # Deployment gate: approved content must be unchanged and re-validate now.
    if rec.approved_content_hash and rec.approved_content_hash != _content_hash(rec.rule_content):
        raise BusinessRuleError("Rule content changed after approval. Re-validate and re-approve before deployment.")
    pattern = session.get(AttackPattern, rec.pattern_id)
    existing_ids = {
        str(r) for r in session.scalars(
            select(DetectionRule.rule_id).where(DetectionRule.engine == rec.target_engine)
        ).all()
    }
    # Exclude this recommendation's own proposed ids from the collision check
    # only when they are not yet registered; validators treat any registered
    # id as a conflict, which correctly blocks redeploy collisions pre-renumber.
    outcomes = validators.run_all(rec.rule_content, rec.target_engine, existing_ids, pattern.evidence if pattern else {})
    failed = [o for o in outcomes if not o.passed]
    if failed:
        rec.validation_passed = False
        rec.status = "validation_failed"
        rec.approved_content_hash = None
        for outcome in outcomes:
            session.add(RuleValidationResult(
                recommendation_id=rec.id, validator=outcome.validator,
                passed=outcome.passed, details=outcome.details,
            ))
        reason = "; ".join(f"{o.validator}: {o.details}" for o in failed)
        _publish("deployment_failed", {
            "recommendation_id": str(rec.id),
            "engine": rec.target_engine,
            "error": reason,
        })
        _notify_telegram(
            session, settings,
            dedupe_key=f"adaptive-deploy:{rec.id}:prevalidation",
            title="Rule deployment blocked by re-validation",
            description=f"{rec.rule_name} — {reason}",
            severity=rec.severity,
        )
        session.commit()
        raise BusinessRuleError("Pre-deployment re-validation failed: " + reason)
    client, owned = _helper(settings, helper_client)
    try:
        host_max = _host_max_ids(client)
        content = rec.rule_content
        # Renumber when the proposed id block collides with DB or host state.
        db_ids = {
            str(r) for r in session.scalars(
                select(DetectionRule.rule_id).where(DetectionRule.engine == rec.target_engine)
            ).all()
        }
        ids_in_content = [m.group(1) for m in (_SID_RE.finditer(content) if rec.target_engine == "suricata" else _WAZUH_ID_RE.finditer(content))]
        host_ceiling = host_max.get(rec.target_engine, 0)
        needs_renumber = any(i in db_ids or int(i) <= host_ceiling for i in ids_in_content)
        if needs_renumber:
            start = max(_ID_FLOORS[rec.target_engine], host_ceiling, _db_max_id(session, rec.target_engine)) + 1
            content, first_id = _renumber_content(content, rec.target_engine, start)
            rec.proposed_rule_id = first_id
            rec.rule_content = content
        result = client.install(engine=rec.target_engine, rule_id=rec.proposed_rule_id, content=content)
        # Health verification: the engine must report the rule as loaded. If not,
        # treat it as a failed deployment and restore the pre-install file.
        loaded = client.list_rules(rec.target_engine)
        if not any(str(rule.get("rule_id")) == str(rec.proposed_rule_id) for rule in loaded):
            raise RuleHelperError(
                f"Rule {rec.proposed_rule_id} was not loaded by {rec.target_engine} after install.",
                category=RuleHelperErrorCategory.VALIDATION_FAILED,
            )
    except RuleHelperError as exc:
        rec.status = "install_failed"
        try:
            client.rollback(engine=rec.target_engine, rule_id=rec.proposed_rule_id,
                            previous_content=None)
        except RuleHelperError:
            logger.warning("Helper restore after failed deployment was unavailable.", exc_info=True)
        _record_history(session, action="install", result="failed", actor=actor,
                        recommendation_id=rec.id, details=exc.message,
                        file_path=ENGINE_FILES[rec.target_engine])
        _audit(session, action="ai_recommendation.install_failed", actor=actor,
               resource_type="ai_recommendation", resource_id=str(rec.id),
               details={"error": exc.message})
        attempt = session.scalar(
            select(func.count()).select_from(RuleInstallationHistory).where(
                RuleInstallationHistory.recommendation_id == rec.id,
                RuleInstallationHistory.action == "install",
            )
        ) or 1
        _publish("deployment_failed", {
            "recommendation_id": str(rec.id),
            "engine": rec.target_engine,
            "error": exc.message,
        })
        _notify_telegram(
            session, settings,
            dedupe_key=f"adaptive-deploy:{rec.id}:{attempt}",
            title="Rule deployment failed",
            description=f"{rec.rule_name} — {exc.message}",
            severity=rec.severity,
        )
        session.commit()
        raise BusinessRuleError(f"Rule installation failed: {exc.message}") from None
    finally:
        if owned:
            client.close()

    backup_path = str(result.get("backup_path") or "") or None
    lines = [ln for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    created_rules: list[DetectionRule] = []
    if rec.target_engine == "suricata":
        for line in lines:
            sid_m = _SID_RE.search(line)
            if not sid_m:
                continue
            rule = _upsert_rule(session, engine="suricata", rule_id=sid_m.group(1),
                                name=rec.rule_name, category=rec.attack_category,
                                severity=rec.severity, source="ai_generated",
                                file_path=SURICATA_FILE, content=line.strip(),
                                actor=actor, pattern_key=pattern.pattern_key if pattern else None)
            created_rules.append(rule)
    else:
        rule = _upsert_rule(session, engine="wazuh", rule_id=rec.proposed_rule_id,
                            name=rec.rule_name, category=rec.attack_category,
                            severity=rec.severity, source="ai_generated",
                            file_path=WAZUH_FILE, content=content.strip(),
                            actor=actor, pattern_key=pattern.pattern_key if pattern else None)
        created_rules.append(rule)

    _record_history(session, action="install", result="success", actor=actor,
                    recommendation_id=rec.id,
                    detection_rule_id=created_rules[0].id if created_rules else None,
                    details="Rule installed and engine reloaded successfully.",
                    file_path=ENGINE_FILES[rec.target_engine], backup_path=backup_path)
    rec.status = "installed"
    rec.detection_rule_id = created_rules[0].id if created_rules else None
    rec.content_hash = _content_hash(rec.rule_content)
    rec.approved_content_hash = rec.content_hash
    for created in created_rules:
        snap = session.scalar(
            select(DetectionRuleVersion).where(
                DetectionRuleVersion.recommendation_id == rec.id,
                DetectionRuleVersion.detection_rule_id.is_(None),
                DetectionRuleVersion.version_number == rec.draft_version,
            ).order_by(DetectionRuleVersion.created_at.desc()).limit(1)
        )
        if snap is not None and len(created_rules) == 1:
            snap.detection_rule_id = created.id
            snap.rule_id = created.rule_id
            snap.content = created.content
            snap.content_hash = _content_hash(created.content)
            snap.approval_status = "approved"
            snap.deployment_status = "deployed"
            snap.deployment_results = {"backup_path": backup_path, "file_path": ENGINE_FILES[rec.target_engine]}
        else:
            _snapshot_version(
                session, actor=actor, recommendation_id=rec.id, detection_rule_id=created.id,
                engine=created.engine, rule_id=created.rule_id, version_number=int(created.version or 1),
                name=created.name, category=created.category, severity=created.severity,
                content=created.content, change_description="Deployed approved rule.",
                approval_status="approved", deployment_status="deployed",
                config={"response_action": rec.response_action or "alert_only"},
            )
    _publish("rule_deployed", {"recommendation_id": str(rec.id), "engine": rec.target_engine,
                               "rule_id": rec.proposed_rule_id})
    _notify_telegram(
        session, settings,
        dedupe_key=f"adaptive-deploy:{rec.id}:success",
        title="Rule deployed successfully",
        description=f"{rec.rule_name} — {rec.target_engine} id {rec.proposed_rule_id}. Backup: {backup_path or 'n/a'}.",
        severity=rec.severity,
    )
    if pattern is not None:
        pattern.status = "installed"
    _audit(session, action="ai_recommendation.installed", actor=actor,
           resource_type="ai_recommendation", resource_id=str(rec.id),
           details={"engine": rec.target_engine, "rule_id": rec.proposed_rule_id,
                    "backup_path": backup_path})
    session.commit()
    return rec


def _upsert_rule(session, *, engine, rule_id, name, category, severity, source,
                 file_path, content, actor, pattern_key=None) -> DetectionRule:
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    existing = session.scalar(
        select(DetectionRule).where(DetectionRule.engine == engine, DetectionRule.rule_id == rule_id)
    )
    if existing is not None:
        existing.previous_content = existing.content
        existing.content = content
        existing.content_hash = digest
        existing.name = name
        existing.category = category
        existing.severity = severity
        existing.source = source
        existing.file_path = file_path
        existing.enabled = True
        existing.version = int(existing.version or 1) + 1
        existing.installed_by_id = actor.id if actor else existing.installed_by_id
        if pattern_key:
            existing.pattern_key = pattern_key
        session.flush()
        return existing
    rule = DetectionRule(
        engine=engine, rule_id=rule_id, name=name, category=category,
        severity=severity, source=source, file_path=file_path, content=content,
        content_hash=digest, enabled=True, version=1, pattern_key=pattern_key,
        installed_by_id=actor.id if actor else None,
    )
    session.add(rule)
    session.flush()
    return rule


@_deployment_locked
def rollback_rule(session: Session, rule_db_id, actor: User, settings: Settings | None = None,
                  *, helper_client: Any | None = None, target_version_id=None,
                  target_version_number: int | None = None, change_description: str | None = None) -> DetectionRule:
    settings = settings or get_settings()
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    if rule.source != "ai_generated":
        raise BusinessRuleError("Only AI-generated rules can be rolled back.")
    # Optional restore-to-version: creates a NEW version row (history preserved).
    target_version: DetectionRuleVersion | None = None
    if target_version_id is not None or target_version_number is not None:
        versions = list_rule_versions(session, rule.id)
        if target_version_id is not None:
            target_version = next((v for v in versions if v.id == target_version_id), None)
        else:
            target_version = next((v for v in versions if v.version_number == target_version_number), None)
        if target_version is None:
            raise NotFoundError("Target rule version not found for this rule.")
        if not (target_version.content or "").strip():
            raise BusinessRuleError("Target version has no content to restore.")
    # Multi-line Suricata recommendations install one DB row per sid sharing a
    # pattern_key; rolling back any one of them removes the whole group.
    targets: list[DetectionRule] = [rule]
    if rule.engine == "suricata" and rule.pattern_key:
        siblings = session.scalars(
            select(DetectionRule).where(
                DetectionRule.engine == "suricata",
                DetectionRule.source == "ai_generated",
                DetectionRule.pattern_key == rule.pattern_key,
                DetectionRule.content != "",
            )
        ).all()
        seen = {rule.id}
        for sibling in siblings:
            if sibling.id not in seen:
                targets.append(sibling)
                seen.add(sibling.id)
    client, owned = _helper(settings, helper_client)
    failures: list[str] = []
    try:
        for target in targets:
            # Restore-to-version applies the snapshot content for the primary
            # rule; sibling Suricata rows keep their previous_content restore.
            restore_content = target_version.content if (target_version is not None and target.id == rule.id) else None
            try:
                result = client.rollback(engine=target.engine, rule_id=target.rule_id,
                                         previous_content=restore_content if restore_content is not None else target.previous_content)
            except RuleHelperError as exc:
                failures.append(f"{target.rule_id}: {exc.message}")
                _record_history(session, action="rollback", result="failed", actor=actor,
                                detection_rule_id=target.id, details=exc.message,
                                file_path=target.file_path)
                continue
            previous = restore_content if restore_content is not None else target.previous_content
            target.content = previous or ""
            target.content_hash = hashlib.sha256(target.content.encode("utf-8")).hexdigest() if previous else ""
            target.enabled = previous is not None
            target.previous_content = None
            target.version = int(target.version or 1) + 1
            if restore_content is not None and target.id == rule.id:
                _snapshot_version(
                    session, actor=actor, recommendation_id=target_version.recommendation_id,
                    detection_rule_id=target.id, engine=target.engine, rule_id=target.rule_id,
                    version_number=_next_rule_version(session, target.id),
                    name=target.name, category=target.category, severity=target.severity,
                    content=restore_content,
                    change_description=(change_description or f"Rollback to version {target_version.version_number}.")[:512],
                    previous_version_id=target_version.id,
                    approval_status="approved", deployment_status="deployed",
                    config=target_version.config or {},
                )
                # Mark the restored-from snapshot as rolled_back source marker stays;
                # history row below preserves the audit trail.
            _record_history(session, action="rollback", result="success", actor=actor,
                            detection_rule_id=target.id,
                            details=(f"Restored version {target_version.version_number}." if restore_content is not None and target.id == rule.id
                                     else "Rolled back to previous content." if previous else "AI rule removed."),
                            file_path=target.file_path,
                            backup_path=str(result.get("backup_path") or "") or None)
    finally:
        if owned:
            client.close()
    _audit(session, action="ai_rule.rolled_back", actor=actor,
           resource_type="detection_rule", resource_id=str(rule.id),
           details={"engine": rule.engine, "rule_id": rule.rule_id,
                    "group_size": len(targets), "failures": failures})
    _publish("rule_rolled_back", {
        "rule_id": str(rule.id),
        "engine": rule.engine,
        "version": target_version.version_number if target_version is not None else None,
        "failures": failures,
    })
    _notify_telegram(
        session, settings,
        dedupe_key=f"adaptive-rollback:{rule.id}:{target_version.id if target_version is not None else 'previous'}",
        title="Rule rolled back",
        description=f"{rule.name or rule.rule_id} — {rule.engine}; {'partial failures: ' + ', '.join(failures) if failures else 'restore completed'}.",
        severity=rule.severity or "high",
    )
    session.commit()
    if failures:
        raise BusinessRuleError(f"Rollback partially failed ({len(failures)}/{len(targets)}): {failures[0]}")
    return rule


@_deployment_locked
def set_rule_enabled(session: Session, rule_db_id, actor: User, enabled: bool,
                     settings: Settings | None = None, *, helper_client: Any | None = None) -> DetectionRule:
    settings = settings or get_settings()
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    if rule.source != "ai_generated":
        raise BusinessRuleError("Only AI-generated rules can be enabled or disabled here.")
    client, owned = _helper(settings, helper_client)
    try:
        client.set_enabled(engine=rule.engine, rule_id=rule.rule_id, enabled=enabled)
    except RuleHelperError as exc:
        _record_history(session, action="enable" if enabled else "disable", result="failed",
                        actor=actor, detection_rule_id=rule.id, details=exc.message,
                        file_path=rule.file_path)
        session.commit()
        raise BusinessRuleError(f"Enable/disable failed: {exc.message}") from None
    finally:
        if owned:
            client.close()
    rule.enabled = enabled
    latest_version = session.scalar(
        select(DetectionRuleVersion).where(DetectionRuleVersion.detection_rule_id == rule.id)
        .order_by(DetectionRuleVersion.version_number.desc()).limit(1)
    )
    if latest_version is not None:
        latest_version.deployment_status = "deployed" if enabled else "disabled"
    _publish("rule_enabled_changed", {"rule_id": str(rule.id), "enabled": enabled})
    _record_history(session, action="enable" if enabled else "disable", result="success",
                    actor=actor, detection_rule_id=rule.id,
                    details=f"Rule {'enabled' if enabled else 'disabled'}.", file_path=rule.file_path)
    _audit(session, action="ai_rule.enabled_changed", actor=actor,
           resource_type="detection_rule", resource_id=str(rule.id), details={"enabled": enabled})
    session.commit()
    return rule


def sync_existing_rules(session: Session, actor: User, settings: Settings | None = None,
                        *, helper_client: Any | None = None) -> SyncResult:
    settings = settings or get_settings()
    client, owned = _helper(settings, helper_client)
    counts = {"suricata": 0, "wazuh": 0}
    skipped = 0
    try:
        for engine in ("suricata", "wazuh"):
            try:
                listed = client.list_rules(engine)
            except RuleHelperError as exc:
                _record_history(session, action="sync", result="failed", actor=actor,
                                details=f"{engine}: {exc.message}", file_path=ENGINE_FILES[engine])
                session.commit()
                raise BusinessRuleError(f"Rule sync failed for {engine}: {exc.message}") from None
            for item in listed:
                rule_id = str(item.get("rule_id") or "")
                if not rule_id:
                    continue
                content = str(item.get("content") or "")
                existing = session.scalar(
                    select(DetectionRule).where(
                        DetectionRule.engine == engine, DetectionRule.rule_id == rule_id
                    )
                )
                if existing is not None and existing.source == "ai_generated":
                    skipped += 1
                    continue
                digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                severity = _severity_bucket(engine, item.get("severity"))
                name = str(item.get("name") or "")[:255]
                if existing is None:
                    session.add(DetectionRule(
                        engine=engine, rule_id=rule_id, name=name, category="other",
                        severity=severity, source="existing",
                        file_path=ENGINE_FILES[engine], content=content,
                        content_hash=digest, enabled=True, version=1,
                    ))
                else:
                    existing.name = name or existing.name
                    existing.severity = severity
                    existing.content = content
                    existing.content_hash = digest
                    existing.file_path = ENGINE_FILES[engine]
                counts[engine] += 1
            _record_history(session, action="sync", result="success", actor=actor,
                            details=f"Synced {counts[engine]} {engine} rules from host.",
                            file_path=ENGINE_FILES[engine])
    finally:
        if owned:
            client.close()
    _audit(session, action="ai_rules.synced", actor=actor,
           resource_type="detection_rules", resource_id="host",
           details={"suricata": counts["suricata"], "wazuh": counts["wazuh"], "skipped_ai": skipped})
    session.commit()
    return SyncResult(suricata_existing=counts["suricata"], wazuh_existing=counts["wazuh"],
                      skipped_ai_managed=skipped)
