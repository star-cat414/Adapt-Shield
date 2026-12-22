"""phase 23 adaptive rule versions, simulations and feedback

Revision ID: a84e6c1f9d25
Revises: f63d9e7a5b02
Create Date: 2026-12-17

Additive only: coverage/fingerprint/hash tracking on patterns,
recommendations and the rule registry, plus immutable version snapshots,
historical simulation rows, and analyst feedback. No existing rows are
deleted; downgrade removes only the new columns/tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "a84e6c1f9d25"
down_revision: str | Sequence[str] | None = "f63d9e7a5b02"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COVERAGE = (
    "known_attack', 'known_intensity', 'potentially_unrecognized', "
    "'benign_unusual', 'insufficient_evidence"
)


def upgrade() -> None:
    op.add_column("attack_patterns", sa.Column("coverage", sa.String(length=32), nullable=False, server_default="insufficient_evidence"))
    op.add_column("attack_patterns", sa.Column("anomaly_score", sa.Float(), nullable=True))
    op.add_column("attack_patterns", sa.Column("fingerprint", sa.String(length=64), nullable=False, server_default=""))
    op.create_check_constraint("pattern_coverage_valid", "attack_patterns", f"coverage IN ('{_COVERAGE}')")

    op.add_column("ai_rule_recommendations", sa.Column("draft_version", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("ai_rule_recommendations", sa.Column("content_hash", sa.String(length=64), nullable=False, server_default=""))
    op.add_column("ai_rule_recommendations", sa.Column("approved_content_hash", sa.String(length=64), nullable=True))
    op.add_column("ai_rule_recommendations", sa.Column("coverage", sa.String(length=32), nullable=False, server_default="insufficient_evidence"))
    op.add_column("ai_rule_recommendations", sa.Column("anomaly_score", sa.Float(), nullable=True))
    op.add_column("ai_rule_recommendations", sa.Column("fingerprint", sa.String(length=64), nullable=False, server_default=""))
    op.add_column("ai_rule_recommendations", sa.Column("response_action", sa.String(length=32), nullable=False, server_default="alert_only"))

    op.add_column("detection_rules", sa.Column("trigger_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("detection_rules", sa.Column("first_triggered_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("detection_rules", sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("detection_rules", sa.Column("false_positive_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("detection_rules", sa.Column("true_positive_count", sa.Integer(), nullable=False, server_default="0"))

    op.create_table(
        "detection_rule_versions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("detection_rule_id", sa.Uuid(), nullable=True),
        sa.Column("recommendation_id", sa.Uuid(), nullable=True),
        sa.Column("engine", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.Column("content_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("config", JSONB(), nullable=False, server_default="{}"),
        sa.Column("change_description", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("previous_version_id", sa.Uuid(), nullable=True),
        sa.Column("approval_status", sa.String(length=32), nullable=False, server_default="draft"),
        sa.Column("deployment_status", sa.String(length=32), nullable=False, server_default="not_deployed"),
        sa.Column("validation_results", JSONB(), nullable=False, server_default="[]"),
        sa.Column("deployment_results", JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("engine IN ('suricata', 'wazuh')", name="rule_version_engine_valid"),
        sa.CheckConstraint(
            "approval_status IN ('draft', 'pending_review', 'approved', 'rejected', 'superseded')",
            name="rule_version_approval_valid",
        ),
        sa.CheckConstraint(
            "deployment_status IN ('not_deployed', 'deployed', 'disabled', 'rolled_back', 'failed')",
            name="rule_version_deployment_valid",
        ),
        sa.ForeignKeyConstraint(["detection_rule_id"], ["detection_rules.id"]),
        sa.ForeignKeyConstraint(["recommendation_id"], ["ai_rule_recommendations.id"]),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["previous_version_id"], ["detection_rule_versions.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("detection_rule_id", "version_number", name="uq_rule_versions_rule_version"),
    )
    op.create_index("ix_rule_versions_detection_rule_id", "detection_rule_versions", ["detection_rule_id"])
    op.create_index("ix_rule_versions_recommendation_id", "detection_rule_versions", ["recommendation_id"])

    op.create_table(
        "rule_simulation_results",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("recommendation_id", sa.Uuid(), nullable=False),
        sa.Column("total_tested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("matched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("support_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("benign_tested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("false_positive_candidates", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("coverage_pct", sa.Float(), nullable=True),
        sa.Column("processing_ms", sa.Float(), nullable=True),
        sa.Column("sufficient_data", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("details", JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["recommendation_id"], ["ai_rule_recommendations.id"]),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_simulations_recommendation_id", "rule_simulation_results", ["recommendation_id"])
    op.create_index("ix_rule_simulations_created_at", "rule_simulation_results", ["created_at"])

    op.create_table(
        "rule_analyst_feedback",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("detection_rule_id", sa.Uuid(), nullable=False),
        sa.Column("analyst_id", sa.Uuid(), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "verdict IN ('true_positive', 'false_positive', 'expected_behavior', 'needs_investigation')",
            name="rule_feedback_verdict_valid",
        ),
        sa.ForeignKeyConstraint(["detection_rule_id"], ["detection_rules.id"]),
        sa.ForeignKeyConstraint(["analyst_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_feedback_detection_rule_id", "rule_analyst_feedback", ["detection_rule_id"])
    op.create_index("ix_rule_feedback_created_at", "rule_analyst_feedback", ["created_at"])


def downgrade() -> None:
    op.drop_table("rule_analyst_feedback")
    op.drop_table("rule_simulation_results")
    op.drop_table("detection_rule_versions")
    op.drop_column("detection_rules", "true_positive_count")
    op.drop_column("detection_rules", "false_positive_count")
    op.drop_column("detection_rules", "last_triggered_at")
    op.drop_column("detection_rules", "first_triggered_at")
    op.drop_column("detection_rules", "trigger_count")
    op.drop_column("ai_rule_recommendations", "response_action")
    op.drop_column("ai_rule_recommendations", "fingerprint")
    op.drop_column("ai_rule_recommendations", "anomaly_score")
    op.drop_column("ai_rule_recommendations", "coverage")
    op.drop_column("ai_rule_recommendations", "approved_content_hash")
    op.drop_column("ai_rule_recommendations", "content_hash")
    op.drop_column("ai_rule_recommendations", "draft_version")
    op.drop_column("attack_patterns", "fingerprint")
    op.drop_column("attack_patterns", "anomaly_score")
    op.drop_column("attack_patterns", "coverage")
