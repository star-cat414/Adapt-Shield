"""AI attack-intelligence models (Phase 17).

Patterns discovered from stored alerts, AI/template-generated rule
recommendations awaiting administrator approval, the registry of detection
rules installed or observed on the detection engines, and the validation /
installation audit history. Nothing in this module executes rules: approval
and installation are explicit administrator actions through the API.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.base import utc_now

_RISK_LEVELS = "low', 'medium', 'high"
_SEVERITIES = "informational', 'low', 'medium', 'high', 'critical"
_COVERAGE = (
    "known_attack', 'known_intensity', 'potentially_unrecognized', "
    "'benign_unusual', 'insufficient_evidence"
)


class AttackPattern(Base):
    __tablename__ = "attack_patterns"
    __table_args__ = (
        CheckConstraint(f"risk_level IN ('{_RISK_LEVELS})", name="risk_level_valid"),
        CheckConstraint(
            "status IN ('new', 'reviewed', 'rules_recommended', 'installed', 'dismissed')",
            name="pattern_status_valid",
        ),
        CheckConstraint(f"coverage IN ('{_COVERAGE})", name="pattern_coverage_valid"),
        Index("ix_attack_patterns_status", "status"),
        Index("ix_attack_patterns_category", "category"),
        Index("ix_attack_patterns_last_seen", "last_seen"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    pattern_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    detection_source: Mapped[str] = mapped_column(String(64), nullable=False, default="mixed")
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, default="low", server_default=text("'low'")
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="new", server_default=text("'new'")
    )
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    coverage: Mapped[str] = mapped_column(
        String(32), nullable=False, default="insufficient_evidence",
        server_default=text("'insufficient_evidence'"),
    )
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default=text("''"))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now,
        server_default=func.now(), onupdate=utc_now,
    )


class AiRuleRecommendation(Base):
    __tablename__ = "ai_rule_recommendations"
    __table_args__ = (
        CheckConstraint(
            "target_engine IN ('suricata', 'wazuh')", name="ai_rec_engine_valid"
        ),
        CheckConstraint(f"severity IN ('{_SEVERITIES})", name="ai_rec_severity_valid"),
        CheckConstraint(
            "status IN ('pending_review', 'approved', 'rejected', "
            "'validation_failed', 'installed', 'install_failed')",
            name="ai_rec_status_valid",
        ),
        Index("ix_ai_recommendations_status", "status"),
        Index("ix_ai_recommendations_engine", "target_engine"),
        Index("ix_ai_recommendations_pattern_id", "pattern_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    pattern_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("attack_patterns.id"), nullable=False
    )
    proposed_rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    target_engine: Mapped[str] = mapped_column(String(32), nullable=False)
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    expected_behavior: Mapped[str] = mapped_column(Text, nullable=False, default="")
    false_positive_risks: Mapped[str] = mapped_column(Text, nullable=False, default="")
    test_cases: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    rule_content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_model: Mapped[str] = mapped_column(String(128), nullable=False, default="deterministic-templates")
    ai_provider: Mapped[str] = mapped_column(String(64), nullable=False, default="deterministic")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending_review",
        server_default=text("'pending_review'"),
    )
    validation_passed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    draft_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default=text("''"))
    approved_content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    coverage: Mapped[str] = mapped_column(
        String(32), nullable=False, default="insufficient_evidence",
        server_default=text("'insufficient_evidence'"),
    )
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default=text("''"))
    response_action: Mapped[str] = mapped_column(
        String(32), nullable=False, default="alert_only", server_default=text("'alert_only'")
    )
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    detection_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now,
        server_default=func.now(), onupdate=utc_now,
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("engine", "rule_id", name="uq_detection_rules_engine_id"),
        CheckConstraint("engine IN ('suricata', 'wazuh')", name="det_rule_engine_valid"),
        CheckConstraint(f"severity IN ('{_SEVERITIES})", name="det_rule_severity_valid"),
        CheckConstraint(
            "source IN ('existing', 'ai_generated')", name="det_rule_source_valid"
        ),
        Index("ix_detection_rules_engine", "engine"),
        Index("ix_detection_rules_source", "source"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    engine: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="existing")
    file_path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    previous_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    pattern_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    first_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    false_positive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    true_positive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    installed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now,
        server_default=func.now(), onupdate=utc_now,
    )


class RuleValidationResult(Base):
    __tablename__ = "rule_validation_results"
    __table_args__ = (
        Index("ix_rule_validations_recommendation_id", "recommendation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    recommendation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ai_rule_recommendations.id"), nullable=False
    )
    validator: Mapped[str] = mapped_column(String(64), nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )


class RuleInstallationHistory(Base):
    __tablename__ = "rule_installation_history"
    __table_args__ = (
        Index("ix_rule_history_recommendation_id", "recommendation_id"),
        Index("ix_rule_history_detection_rule_id", "detection_rule_id"),
        Index("ix_rule_history_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    recommendation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ai_rule_recommendations.id"), nullable=True
    )
    detection_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    backup_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )


class DetectionRuleVersion(Base):
    """Immutable snapshot of one detection-rule revision."""

    __tablename__ = "detection_rule_versions"
    __table_args__ = (
        UniqueConstraint(
            "detection_rule_id", "version_number", name="uq_rule_versions_rule_version"
        ),
        CheckConstraint("engine IN ('suricata', 'wazuh')", name="rule_version_engine_valid"),
        CheckConstraint(
            "approval_status IN ('draft', 'pending_review', 'approved', 'rejected', 'superseded')",
            name="rule_version_approval_valid",
        ),
        CheckConstraint(
            "deployment_status IN ('not_deployed', 'deployed', 'disabled', 'rolled_back', 'failed')",
            name="rule_version_deployment_valid",
        ),
        Index("ix_rule_versions_detection_rule_id", "detection_rule_id"),
        Index("ix_rule_versions_recommendation_id", "recommendation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    detection_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id"), nullable=True
    )
    recommendation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ai_rule_recommendations.id"), nullable=True
    )
    engine: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    config: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    change_description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    previous_version_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rule_versions.id"), nullable=True
    )
    approval_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="draft", server_default=text("'draft'")
    )
    deployment_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_deployed", server_default=text("'not_deployed'")
    )
    validation_results: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    deployment_results: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )


class RuleSimulationResult(Base):
    __tablename__ = "rule_simulation_results"
    __table_args__ = (
        Index("ix_rule_simulations_recommendation_id", "recommendation_id"),
        Index("ix_rule_simulations_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    recommendation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ai_rule_recommendations.id"), nullable=False
    )
    total_tested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    matched_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    support_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    benign_tested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positive_candidates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    coverage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    processing_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    sufficient_data: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )


class RuleAnalystFeedback(Base):
    __tablename__ = "rule_analyst_feedback"
    __table_args__ = (
        CheckConstraint(
            "verdict IN ('true_positive', 'false_positive', 'expected_behavior', 'needs_investigation')",
            name="rule_feedback_verdict_valid",
        ),
        Index("ix_rule_feedback_detection_rule_id", "detection_rule_id"),
        Index("ix_rule_feedback_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    detection_rule_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id"), nullable=False
    )
    analyst_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
