"""AI attack-intelligence request/response contracts (Phase 17)."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from app.schemas.base import InputModel, ORMModel


class PatternRead(ORMModel):
    id: UUID
    pattern_key: str
    name: str
    category: str
    detection_source: str
    risk_level: str
    status: str
    event_count: int
    coverage: str = "insufficient_evidence"
    anomaly_score: float | None = None
    fingerprint: str = ""
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class ValidationRead(ORMModel):
    id: UUID
    recommendation_id: UUID
    validator: str
    passed: bool
    details: str
    created_at: datetime


class RecommendationRead(ORMModel):
    id: UUID
    pattern_id: UUID
    proposed_rule_id: str
    rule_name: str
    target_engine: str
    attack_category: str
    severity: str
    description: str
    reason: str
    expected_behavior: str
    false_positive_risks: str
    test_cases: list[Any] = Field(default_factory=list)
    rule_content: str
    confidence: float | None = None
    ai_model: str
    ai_provider: str
    status: str
    validation_passed: bool
    draft_version: int = 1
    content_hash: str = ""
    approved_content_hash: str | None = None
    coverage: str = "insufficient_evidence"
    anomaly_score: float | None = None
    fingerprint: str = ""
    response_action: str = "alert_only"
    decided_by_id: UUID | None = None
    decided_at: datetime | None = None
    rejection_reason: str | None = None
    detection_rule_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class RecommendationDetail(RecommendationRead):
    pattern: PatternRead
    validations: list[ValidationRead] = Field(default_factory=list)


class DetectionRuleRead(ORMModel):
    id: UUID
    engine: str
    rule_id: str
    name: str
    category: str
    severity: str
    source: str
    file_path: str
    content: str
    previous_content: str | None = None
    content_hash: str
    enabled: bool
    version: int
    pattern_key: str | None = None
    trigger_count: int = 0
    first_triggered_at: datetime | None = None
    last_triggered_at: datetime | None = None
    false_positive_count: int = 0
    true_positive_count: int = 0
    installed_by_id: UUID | None = None
    created_at: datetime
    updated_at: datetime


class HistoryRead(ORMModel):
    id: UUID
    recommendation_id: UUID | None = None
    detection_rule_id: UUID | None = None
    action: str
    result: str
    details: str
    file_path: str | None = None
    backup_path: str | None = None
    actor_id: UUID | None = None
    created_at: datetime


class AiOverviewRead(ORMModel):
    patterns_analyzed: int
    patterns_total: int
    patterns_new: int
    recommendations_total: int
    pending_review: int
    approved: int
    rejected: int
    validation_failed: int
    installed: int
    install_failed: int
    last_discovery_at: datetime | None = None
    # Phase 23 adaptive counters (defaults keep older payloads valid).
    potentially_unrecognized: int = 0
    active_ai_rules: int = 0
    disabled_rules: int = 0
    failed_deployments: int = 0
    rolled_back_rules: int = 0
    # Live provider configuration (additive; secrets are never exposed).
    ai_provider_configured: bool = False
    ai_provider_label: str = "deterministic"
    ai_model: str = "deterministic-templates"
    ai_provider_reachable: bool | None = None


class DiscoverRequest(InputModel):
    days: int = Field(default=30, ge=1, le=90)
    min_events: int | None = Field(default=None, ge=2, le=1000)


class DiscoverResult(ORMModel):
    analyzed_events: int
    patterns_found: int
    patterns_created: int
    recommendations_created: int
    skipped_existing: int


class RejectRequest(InputModel):
    reason: str | None = Field(default=None, max_length=512)


class RuleListResponse(ORMModel):
    items: list[DetectionRuleRead]
    total: int = Field(ge=0)


class SyncResult(ORMModel):
    suricata_existing: int
    wazuh_existing: int
    skipped_ai_managed: int


class PatternListResponse(ORMModel):
    items: list[PatternRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)


class RecommendationListResponse(ORMModel):
    items: list[RecommendationRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)


class DetectionRuleDetail(DetectionRuleRead):
    history: list[HistoryRead] = Field(default_factory=list)


class HistoryListResponse(ORMModel):
    items: list[HistoryRead]
    total: int = Field(ge=0)


# --------------------------------------------------------------------------- #
# Phase 23: editing, simulation, versions, feedback, compare
# --------------------------------------------------------------------------- #

class EditRecommendationRequest(InputModel):
    rule_name: str | None = Field(default=None, min_length=1, max_length=255)
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None
    description: str | None = Field(default=None, max_length=4000)
    reason: str | None = Field(default=None, max_length=4000)
    expected_behavior: str | None = Field(default=None, max_length=4000)
    false_positive_risks: str | None = Field(default=None, max_length=4000)
    rule_content: str | None = Field(default=None, min_length=1, max_length=8192)
    response_action: Literal["alert_only"] | None = None
    change_description: str | None = Field(default=None, max_length=512)


class SimulationRead(ORMModel):
    id: UUID
    recommendation_id: UUID
    total_tested: int
    matched_count: int
    support_count: int
    benign_tested: int
    false_positive_candidates: int
    coverage_pct: float | None = None
    processing_ms: float | None = None
    sufficient_data: bool
    details: dict[str, Any] = Field(default_factory=dict)
    created_by_id: UUID | None = None
    created_at: datetime


class RuleVersionRead(ORMModel):
    id: UUID
    detection_rule_id: UUID | None = None
    recommendation_id: UUID | None = None
    engine: str
    rule_id: str
    version_number: int
    name: str
    category: str
    severity: str
    content: str
    content_hash: str
    config: dict[str, Any] = Field(default_factory=dict)
    change_description: str
    created_by_id: UUID | None = None
    previous_version_id: UUID | None = None
    approval_status: str
    deployment_status: str
    validation_results: list[Any] = Field(default_factory=list)
    deployment_results: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class RuleVersionListResponse(ORMModel):
    items: list[RuleVersionRead]
    total: int = Field(ge=0)


class FeedbackRequest(InputModel):
    verdict: Literal["true_positive", "false_positive", "expected_behavior", "needs_investigation"]
    comment: str | None = Field(default=None, max_length=1000)


class FeedbackRead(ORMModel):
    id: UUID
    detection_rule_id: UUID
    analyst_id: UUID
    verdict: str
    comment: str
    created_at: datetime


class DeploymentListResponse(ORMModel):
    items: list[HistoryRead]
    total: int = Field(ge=0)


class RollbackRequest(InputModel):
    target_version_id: UUID | None = None
    target_version_number: int | None = Field(default=None, ge=1)
    change_description: str | None = Field(default=None, max_length=512)


class VersionCompareRead(ORMModel):
    rule_id: str
    engine: str
    from_version: RuleVersionRead
    to_version: RuleVersionRead
    content_equal: bool
    changed_fields: list[str] = Field(default_factory=list)
