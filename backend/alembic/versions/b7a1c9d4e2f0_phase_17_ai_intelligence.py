"""phase 17 AI attack intelligence tables

Revision ID: b7a1c9d4e2f0
Revises: e2b4c6d8f901
Create Date: 2026-12-16

Additive only: creates attack_patterns, ai_rule_recommendations,
detection_rules, rule_validation_results and rule_installation_history.
No existing rows or tables are modified. Downgrade drops the new tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "b7a1c9d4e2f0"
down_revision: str | Sequence[str] | None = "e2b4c6d8f901"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SEVERITIES = "informational', 'low', 'medium', 'high', 'critical"


def upgrade() -> None:
    op.create_table(
        "attack_patterns",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("pattern_key", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column("detection_source", sa.String(length=64), nullable=False, server_default="mixed"),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="new"),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence", JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("risk_level IN ('low', 'medium', 'high')", name="risk_level_valid"),
        sa.CheckConstraint(
            "status IN ('new', 'reviewed', 'rules_recommended', 'installed', 'dismissed')",
            name="pattern_status_valid",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("pattern_key"),
    )
    op.create_index("ix_attack_patterns_status", "attack_patterns", ["status"])
    op.create_index("ix_attack_patterns_category", "attack_patterns", ["category"])
    op.create_index("ix_attack_patterns_last_seen", "attack_patterns", ["last_seen"])

    op.create_table(
        "detection_rules",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("engine", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("source", sa.String(length=32), nullable=False, server_default="existing"),
        sa.Column("file_path", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.Column("previous_content", sa.Text(), nullable=True),
        sa.Column("content_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("pattern_key", sa.String(length=128), nullable=True),
        sa.Column("installed_by_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("engine IN ('suricata', 'wazuh')", name="det_rule_engine_valid"),
        sa.CheckConstraint(f"severity IN ('{_SEVERITIES}')", name="det_rule_severity_valid"),
        sa.CheckConstraint("source IN ('existing', 'ai_generated')", name="det_rule_source_valid"),
        sa.ForeignKeyConstraint(["installed_by_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("engine", "rule_id", name="uq_detection_rules_engine_id"),
    )
    op.create_index("ix_detection_rules_engine", "detection_rules", ["engine"])
    op.create_index("ix_detection_rules_source", "detection_rules", ["source"])

    op.create_table(
        "ai_rule_recommendations",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("pattern_id", sa.Uuid(), nullable=False),
        sa.Column("proposed_rule_id", sa.String(length=32), nullable=False),
        sa.Column("rule_name", sa.String(length=255), nullable=False),
        sa.Column("target_engine", sa.String(length=32), nullable=False),
        sa.Column("attack_category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("expected_behavior", sa.Text(), nullable=False, server_default=""),
        sa.Column("false_positive_risks", sa.Text(), nullable=False, server_default=""),
        sa.Column("test_cases", JSONB(), nullable=False, server_default="[]"),
        sa.Column("rule_content", sa.Text(), nullable=False, server_default=""),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("ai_model", sa.String(length=128), nullable=False, server_default="deterministic-templates"),
        sa.Column("ai_provider", sa.String(length=64), nullable=False, server_default="deterministic"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="pending_review"),
        sa.Column("validation_passed", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("decided_by_id", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rejection_reason", sa.String(length=512), nullable=True),
        sa.Column("detection_rule_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("target_engine IN ('suricata', 'wazuh')", name="ai_rec_engine_valid"),
        sa.CheckConstraint(f"severity IN ('{_SEVERITIES}')", name="ai_rec_severity_valid"),
        sa.CheckConstraint(
            "status IN ('pending_review', 'approved', 'rejected', 'validation_failed', 'installed', 'install_failed')",
            name="ai_rec_status_valid",
        ),
        sa.ForeignKeyConstraint(["pattern_id"], ["attack_patterns.id"]),
        sa.ForeignKeyConstraint(["decided_by_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["detection_rule_id"], ["detection_rules.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_recommendations_status", "ai_rule_recommendations", ["status"])
    op.create_index("ix_ai_recommendations_engine", "ai_rule_recommendations", ["target_engine"])
    op.create_index("ix_ai_recommendations_pattern_id", "ai_rule_recommendations", ["pattern_id"])

    op.create_table(
        "rule_validation_results",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("recommendation_id", sa.Uuid(), nullable=False),
        sa.Column("validator", sa.String(length=64), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("details", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["recommendation_id"], ["ai_rule_recommendations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_validations_recommendation_id", "rule_validation_results", ["recommendation_id"])

    op.create_table(
        "rule_installation_history",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("recommendation_id", sa.Uuid(), nullable=True),
        sa.Column("detection_rule_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("details", sa.Text(), nullable=False, server_default=""),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("backup_path", sa.String(length=512), nullable=True),
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["recommendation_id"], ["ai_rule_recommendations.id"]),
        sa.ForeignKeyConstraint(["detection_rule_id"], ["detection_rules.id"]),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_history_recommendation_id", "rule_installation_history", ["recommendation_id"])
    op.create_index("ix_rule_history_detection_rule_id", "rule_installation_history", ["detection_rule_id"])
    op.create_index("ix_rule_history_created_at", "rule_installation_history", ["created_at"])


def downgrade() -> None:
    op.drop_table("rule_installation_history")
    op.drop_table("rule_validation_results")
    op.drop_table("ai_rule_recommendations")
    op.drop_table("detection_rules")
    op.drop_table("attack_patterns")
