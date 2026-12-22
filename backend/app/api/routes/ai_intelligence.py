"""AI attack-intelligence API routes (Phase 17).

Reads require ``alerts:read``; every mutation (discovery, validation,
approval, installation, rollback, enable/disable, host sync) requires
``system:settings`` — in this single-administrator deployment that means
only the administrator. The AI never installs anything by itself: install
requires a prior explicit approval and a passed validation.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.api.dependencies.rate_limit import limit_mutations
from app.core.config import Settings, get_settings
from app.core.exceptions import NotFoundError
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.rule_helper.client import RuleHelperClient
from app.models.ai_intelligence import (
    AiRuleRecommendation,
    AttackPattern,
    DetectionRule,
    RuleInstallationHistory,
)
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.ai_intelligence import (
    AiOverviewRead,
    DeploymentListResponse,
    DetectionRuleDetail,
    DetectionRuleRead,
    DiscoverRequest,
    DiscoverResult,
    EditRecommendationRequest,
    FeedbackRead,
    FeedbackRequest,
    HistoryListResponse,
    PatternListResponse,
    PatternRead,
    RecommendationDetail,
    RecommendationListResponse,
    RecommendationRead,
    RejectRequest,
    RollbackRequest,
    RuleVersionListResponse,
    RuleVersionRead,
    SimulationRead,
    SyncResult,
    VersionCompareRead,
)
from app.services.ai_intelligence import service as ai_service

ai_router = APIRouter(prefix="/ai", tags=["ai-intelligence"])
rules_router = APIRouter(prefix="/rules", tags=["detection-rules"])
# Phase 23 spec aliases (same handlers/services, spec-named paths).
adaptive_router = APIRouter(prefix="/adaptive", tags=["adaptive-detection"])
security_rules_router = APIRouter(prefix="/security-rules", tags=["security-rules"])


def get_rule_helper_client() -> Iterator[RuleHelperClient]:
    client = RuleHelperClient.from_settings(get_settings())
    try:
        client.connect()
        yield client
    finally:
        client.close()


# --------------------------------------------------------------------------- #
# AI intelligence
# --------------------------------------------------------------------------- #


@ai_router.get("/overview", response_model=AiOverviewRead, summary="AI intelligence counters")
def ai_overview(
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> AiOverviewRead:
    return ai_service.overview(session)


@ai_router.post("/discover", response_model=DiscoverResult, summary="Run attack-pattern discovery")
def ai_discover(
    payload: DiscoverRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("discover")),
) -> DiscoverResult:
    return ai_service.discover(
        session, user, days=payload.days, min_events=payload.min_events,
        helper_client=client,
    )


@ai_router.get("/patterns", response_model=PatternListResponse, summary="List discovered attack patterns")
def list_patterns(
    status: str | None = Query(default=None, max_length=32),
    category: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> PatternListResponse:
    query = select(AttackPattern)
    if status:
        query = query.where(AttackPattern.status == status)
    if category:
        query = query.where(AttackPattern.category == category)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(AttackPattern.last_seen.desc())
        .offset((page - 1) * page_size).limit(page_size)
    ).all()
    return PatternListResponse(items=list(rows), total=int(total), page=page, page_size=page_size)


@ai_router.get("/patterns/{pattern_id}", response_model=PatternRead, summary="Get a discovered attack pattern")
def pattern_detail(
    pattern_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> AttackPattern:
    return ai_service.get_pattern_detail(session, pattern_id)


@ai_router.get("/recommendations", response_model=RecommendationListResponse, summary="List AI rule recommendations")
def list_recommendations(
    status: str | None = Query(default=None, max_length=32),
    engine: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RecommendationListResponse:
    query = select(AiRuleRecommendation)
    if status:
        query = query.where(AiRuleRecommendation.status == status)
    if engine:
        query = query.where(AiRuleRecommendation.target_engine == engine)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(AiRuleRecommendation.created_at.desc())
        .offset((page - 1) * page_size).limit(page_size)
    ).all()
    return RecommendationListResponse(items=list(rows), total=int(total), page=page, page_size=page_size)


@ai_router.get("/recommendations/{rec_id}", response_model=RecommendationDetail, summary="Get a recommendation with validation results")
def recommendation_detail(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RecommendationDetail:
    return ai_service.get_recommendation_detail(session, rec_id)


@ai_router.post("/recommendations/{rec_id}/validate", response_model=RecommendationDetail, summary="Validate a recommendation (syntax, safety, functional)")
def validate_recommendation(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("validate")),
) -> RecommendationDetail:
    return ai_service.validate_recommendation(session, rec_id, user)


@ai_router.post("/recommendations/{rec_id}/approve", response_model=RecommendationRead, summary="Approve a validated recommendation")
def approve_recommendation(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("approve")),
) -> AiRuleRecommendation:
    return ai_service.approve_recommendation(session, rec_id, user)


@ai_router.post("/recommendations/{rec_id}/reject", response_model=RecommendationRead, summary="Reject a recommendation")
def reject_recommendation(
    rec_id: uuid.UUID,
    payload: RejectRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("reject")),
) -> AiRuleRecommendation:
    return ai_service.reject_recommendation(session, rec_id, user, payload.reason)


@ai_router.post("/recommendations/{rec_id}/edit", response_model=RecommendationDetail, summary="Edit a recommendation (new draft version; clears validation/approval)")
def edit_recommendation(
    rec_id: uuid.UUID,
    payload: EditRecommendationRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("edit")),
) -> RecommendationDetail:
    return ai_service.edit_recommendation(session, rec_id, user, payload)


@ai_router.post("/recommendations/{rec_id}/simulate", response_model=SimulationRead, summary="Simulate a recommendation against stored history")
def simulate_recommendation(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("simulate")),
) -> object:
    return ai_service.simulate_recommendation(session, rec_id, user)


@ai_router.get("/recommendations/{rec_id}/simulations", summary="List historical simulations for a recommendation")
def list_simulations(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> dict:
    rows = ai_service.list_simulations(session, rec_id)
    return {"items": [SimulationRead.model_validate(r).model_dump(mode="json") for r in rows], "total": len(rows)}


@ai_router.post("/recommendations/{rec_id}/install", response_model=RecommendationRead, summary="Install an approved recommendation on the detection engine")
def install_recommendation(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("install", deployment=True)),
) -> AiRuleRecommendation:
    return ai_service.install_recommendation(session, rec_id, user, helper_client=client)


# --------------------------------------------------------------------------- #
# Detection rules registry
# --------------------------------------------------------------------------- #


@rules_router.get("", summary="List registered detection rules")
def list_rules(
    engine: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> dict:
    query = select(DetectionRule)
    if engine:
        query = query.where(DetectionRule.engine == engine)
    if source:
        query = query.where(DetectionRule.source == source)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(DetectionRule.engine, DetectionRule.rule_id)
        .offset((page - 1) * page_size).limit(page_size)
    ).all()
    return {
        "items": [DetectionRuleRead.model_validate(r) for r in rows],
        "total": int(total), "page": page, "page_size": page_size,
    }


@rules_router.post("/sync-from-host", response_model=SyncResult, summary="Sync existing rules from Ubuntu engines")
def sync_rules(
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("sync")),
) -> SyncResult:
    return ai_service.sync_existing_rules(session, user, helper_client=client)


@rules_router.get("/{rule_db_id}", response_model=DetectionRuleDetail, summary="Get a detection rule with history")
def rule_detail(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> DetectionRuleDetail:
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    history = session.scalars(
        select(RuleInstallationHistory)
        .where(RuleInstallationHistory.detection_rule_id == rule.id)
        .order_by(RuleInstallationHistory.created_at.desc()).limit(50)
    ).all()
    return DetectionRuleDetail(**DetectionRuleRead.model_validate(rule).model_dump(), history=list(history))


@rules_router.post("/{rule_db_id}/enable", response_model=DetectionRuleRead, summary="Enable an AI-managed rule")
def enable_rule(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("enable", deployment=True)),
) -> DetectionRule:
    return ai_service.set_rule_enabled(session, rule_db_id, user, True, helper_client=client)


@rules_router.post("/{rule_db_id}/disable", response_model=DetectionRuleRead, summary="Disable an AI-managed rule")
def disable_rule(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("disable", deployment=True)),
) -> DetectionRule:
    return ai_service.set_rule_enabled(session, rule_db_id, user, False, helper_client=client)


@rules_router.post("/{rule_db_id}/rollback", response_model=DetectionRuleRead, summary="Roll back an AI-installed rule")
def rollback_rule(
    rule_db_id: uuid.UUID,
    payload: RollbackRequest | None = None,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("rollback", deployment=True)),
) -> DetectionRule:
    return ai_service.rollback_rule(
        session, rule_db_id, user, helper_client=client,
        target_version_id=payload.target_version_id if payload else None,
        target_version_number=payload.target_version_number if payload else None,
        change_description=payload.change_description if payload else None,
    )


@rules_router.get("/{rule_db_id}/versions", response_model=RuleVersionListResponse, summary="List immutable versions of a rule")
def rule_versions(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RuleVersionListResponse:
    rows = ai_service.list_rule_versions(session, rule_db_id)
    return RuleVersionListResponse(items=[RuleVersionRead.model_validate(r) for r in rows], total=len(rows))


@rules_router.get("/{rule_db_id}/compare", response_model=VersionCompareRead, summary="Compare two rule versions")
def rule_compare(
    rule_db_id: uuid.UUID,
    v1: int = Query(..., ge=1),
    v2: int = Query(..., ge=1),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> VersionCompareRead:
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    a, b, changed = ai_service.compare_rule_versions(session, rule_db_id, v1, v2)
    return VersionCompareRead(
        rule_id=rule.rule_id, engine=rule.engine,
        from_version=RuleVersionRead.model_validate(a),
        to_version=RuleVersionRead.model_validate(b),
        content_equal=(a.content == b.content), changed_fields=changed,
    )


@security_rules_router.get("/deployments", response_model=DeploymentListResponse, summary="List rule deployment history")
def list_deployments(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> DeploymentListResponse:
    total = session.scalar(select(func.count()).select_from(RuleInstallationHistory)) or 0
    rows = session.scalars(
        select(RuleInstallationHistory).order_by(RuleInstallationHistory.created_at.desc())
        .offset((page - 1) * page_size).limit(page_size)
    ).all()
    from app.schemas.ai_intelligence import HistoryRead

    return DeploymentListResponse(
        items=[HistoryRead.model_validate(r) for r in rows], total=int(total)
    )


@security_rules_router.get("/audit-logs", summary="List audit records for rule operations")
def list_rule_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> dict:
    query = select(AuditLog).where(
        AuditLog.action.like("ai_recommendation.%") | AuditLog.action.like("ai_rule%")
        | AuditLog.action.like("ai_rules.%")
    )
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(AuditLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return {
        "items": [
            {
                "id": str(r.id), "user_id": str(r.user_id) if r.user_id else None,
                "action": r.action, "resource_type": r.resource_type,
                "resource_id": r.resource_id, "details": r.details,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
        "total": int(total), "page": page, "page_size": page_size,
    }


@security_rules_router.get("", summary="List registered detection rules (spec alias)")
def list_security_rules(
    engine: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> dict:
    return list_rules(engine=engine, source=source, page=page, page_size=page_size, session=session, _=_)  # type: ignore[arg-type]


@security_rules_router.get("/{rule_db_id}", response_model=DetectionRuleDetail, summary="Get a security rule (spec alias)")
def security_rule_detail(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> DetectionRuleDetail:
    return rule_detail(rule_db_id, session=session, _=_)  # type: ignore[arg-type]


@security_rules_router.get("/{rule_db_id}/versions", response_model=RuleVersionListResponse, summary="Rule versions (spec alias)")
def security_rule_versions(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RuleVersionListResponse:
    return rule_versions(rule_db_id, session=session, _=_)  # type: ignore[arg-type]


@security_rules_router.get("/{rule_db_id}/compare", response_model=VersionCompareRead, summary="Compare versions (spec alias)")
def security_rule_compare(
    rule_db_id: uuid.UUID,
    v1: int = Query(..., ge=1),
    v2: int = Query(..., ge=1),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> VersionCompareRead:
    return rule_compare(rule_db_id, v1=v1, v2=v2, session=session, _=_)  # type: ignore[arg-type]


@security_rules_router.post("/{rule_db_id}/deploy", response_model=DetectionRuleRead, summary="Deploy/re-enable an AI rule")
def deploy_security_rule(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("deploy", deployment=True)),
) -> DetectionRule:
    rule = session.get(DetectionRule, rule_db_id)
    if rule is None:
        raise NotFoundError("Detection rule not found.")
    if rule.enabled and (rule.content or "").strip():
        from app.core.exceptions import BusinessRuleError

        raise BusinessRuleError("Rule is already deployed and enabled.")
    return ai_service.set_rule_enabled(session, rule_db_id, user, True, helper_client=client)


@security_rules_router.post("/{rule_db_id}/disable", response_model=DetectionRuleRead, summary="Disable a rule (spec alias)")
def disable_security_rule(
    rule_db_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("disable", deployment=True)),
) -> DetectionRule:
    return ai_service.set_rule_enabled(session, rule_db_id, user, False, helper_client=client)


@security_rules_router.post("/{rule_db_id}/rollback", response_model=DetectionRuleRead, summary="Roll back a rule (spec alias)")
def rollback_security_rule(
    rule_db_id: uuid.UUID,
    payload: RollbackRequest | None = None,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    client: RuleHelperClient = Depends(get_rule_helper_client),
    _: None = Depends(limit_mutations("rollback", deployment=True)),
) -> DetectionRule:
    return rollback_rule(rule_db_id, payload, session=session, user=user, client=client)  # type: ignore[arg-type]


@security_rules_router.post("/{rule_db_id}/feedback", response_model=FeedbackRead, summary="Record analyst feedback for a rule")
def rule_feedback(
    rule_db_id: uuid.UUID,
    payload: FeedbackRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("feedback")),
) -> object:
    return ai_service.record_rule_feedback(session, rule_db_id, user, payload.verdict, payload.comment)


# --- Adaptive aliases ------------------------------------------------------- #

@adaptive_router.get("/rule-discovery/overview", response_model=AiOverviewRead, summary="Adaptive discovery overview")
def adaptive_overview(
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> AiOverviewRead:
    return ai_service.overview(session)


@adaptive_router.get("/rule-discovery/candidates", response_model=PatternListResponse, summary="List pattern candidates")
def adaptive_candidates(
    status: str | None = Query(default=None, max_length=32),
    category: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> PatternListResponse:
    return list_patterns(status=status, category=category, page=page, page_size=page_size, session=session, _=_)  # type: ignore[arg-type]


@adaptive_router.get("/rule-discovery/candidates/{pattern_id}", response_model=PatternRead, summary="Get pattern candidate")
def adaptive_candidate_detail(
    pattern_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> AttackPattern:
    return ai_service.get_pattern_detail(session, pattern_id)


@adaptive_router.get("/rule-recommendations", response_model=RecommendationListResponse, summary="List recommendations (spec alias)")
def adaptive_recommendations(
    status: str | None = Query(default=None, max_length=32),
    engine: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RecommendationListResponse:
    return list_recommendations(status=status, engine=engine, page=page, page_size=page_size, session=session, _=_)  # type: ignore[arg-type]


@adaptive_router.get("/rule-recommendations/{rec_id}", response_model=RecommendationDetail, summary="Get recommendation (spec alias)")
def adaptive_recommendation_detail(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> RecommendationDetail:
    return ai_service.get_recommendation_detail(session, rec_id)


@adaptive_router.post("/rule-recommendations/{rec_id}/edit", response_model=RecommendationDetail, summary="Edit recommendation (spec alias)")
def adaptive_edit(
    rec_id: uuid.UUID,
    payload: EditRecommendationRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("edit")),
) -> RecommendationDetail:
    return ai_service.edit_recommendation(session, rec_id, user, payload)


@adaptive_router.post("/rule-recommendations/{rec_id}/validate", response_model=RecommendationDetail, summary="Validate recommendation (spec alias)")
def adaptive_validate(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("validate")),
) -> RecommendationDetail:
    return ai_service.validate_recommendation(session, rec_id, user)


@adaptive_router.post("/rule-recommendations/{rec_id}/simulate", response_model=SimulationRead, summary="Simulate recommendation (spec alias)")
def adaptive_simulate(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("simulate")),
) -> object:
    return ai_service.simulate_recommendation(session, rec_id, user)


@adaptive_router.post("/rule-recommendations/{rec_id}/approve", response_model=RecommendationRead, summary="Approve recommendation (spec alias)")
def adaptive_approve(
    rec_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("approve")),
) -> AiRuleRecommendation:
    return ai_service.approve_recommendation(session, rec_id, user)


@adaptive_router.post("/rule-recommendations/{rec_id}/reject", response_model=RecommendationRead, summary="Reject recommendation (spec alias)")
def adaptive_reject(
    rec_id: uuid.UUID,
    payload: RejectRequest,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    _: None = Depends(limit_mutations("reject")),
) -> AiRuleRecommendation:
    return ai_service.reject_recommendation(session, rec_id, user, payload.reason)
