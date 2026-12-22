"""phase 7 policy engine

Revision ID: d7f1a9c3b508
Revises: c6e8b3d5a729
Create Date: 2026-12-09 16:00:00.000000

Extends the Phase 2 ``policies`` and ``response_actions`` tables so the
Phase 7 decision engine can store declarative conditions and explainable,
non-executed decisions:

* ``policies``: expands the allowed ``action_type`` values (log_only,
  ignore, create_incident in addition to block_ip/unblock_ip) and adds
  ``priority``, ``policy_category``, validated declarative ``conditions``
  (JSONB), ``excluded_source_ips``/``excluded_destination_ips`` (JSONB lists
  of IP/CIDR strings), ``cooldown_seconds``, ``version`` and
  ``last_triggered_at``. New columns are nullable or defaulted.
* ``response_actions``: becomes the decision record store. ``incident_id``
  and ``target_ip`` become nullable (decisions can precede an incident or
  have no target), ``action_type`` gains ``policy_evaluation``, and
  ``execution_status`` gains the decision lifecycle values
  ``pending_approval``/``approved``/``rejected``/``not_applicable``.
  Adds ``policy_id``/``alert_id`` links, ``decision_type``, ``reason``,
  ``evaluation_details`` (JSONB explanation) and a unique nullable
  ``dedupe_key`` used to make repeated evaluations idempotent.

Downgrade restores the Phase 2 constraints and drops the new columns. Note
downgrade will fail if policy_evaluation rows with NULL incident/target or
the new status values exist — delete those decision rows first.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "d7f1a9c3b508"
down_revision: str | Sequence[str] | None = "c6e8b3d5a729"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # --- policies -----------------------------------------------------------
    op.add_column(
        "policies",
        sa.Column("priority", sa.Integer(), nullable=False, server_default="100"),
    )
    op.add_column(
        "policies",
        sa.Column("policy_category", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "policies",
        sa.Column(
            "conditions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "policies",
        sa.Column(
            "excluded_source_ips",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "policies",
        sa.Column(
            "excluded_destination_ips",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "policies",
        sa.Column("cooldown_seconds", sa.Integer(), nullable=True),
    )
    op.add_column(
        "policies",
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "policies",
        sa.Column("last_triggered_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        "priority_range", "policies", "priority BETWEEN 0 AND 1000"
    )
    op.create_check_constraint(
        "cooldown_non_negative",
        "policies",
        "cooldown_seconds IS NULL OR cooldown_seconds >= 0",
    )
    op.create_check_constraint("version_positive", "policies", "version >= 1")
    op.create_index("ix_policies_priority", "policies", ["priority"], unique=False)
    op.execute("ALTER TABLE policies DROP CONSTRAINT ck_policies_action_type_valid")
    op.execute(
        "ALTER TABLE policies ADD CONSTRAINT ck_policies_action_type_valid "
        "CHECK (action_type IN ('block_ip', 'unblock_ip', 'log_only', 'ignore', 'create_incident'))"
    )

    # --- response_actions -----------------------------------------------------
    op.add_column(
        "response_actions",
        sa.Column(
            "policy_id",
            sa.Uuid(),
            sa.ForeignKey("policies.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "response_actions",
        sa.Column(
            "alert_id",
            sa.Uuid(),
            sa.ForeignKey("alerts.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "response_actions",
        sa.Column("decision_type", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "response_actions",
        sa.Column("reason", sa.Text(), nullable=True),
    )
    op.add_column(
        "response_actions",
        sa.Column(
            "evaluation_details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "response_actions",
        sa.Column("dedupe_key", sa.String(length=128), nullable=True),
    )
    op.create_unique_constraint(
        "uq_response_actions_dedupe_key", "response_actions", ["dedupe_key"]
    )
    op.alter_column("response_actions", "incident_id", nullable=True)
    op.alter_column("response_actions", "target_ip", nullable=True)
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_action_type_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_action_type_valid "
        "CHECK (action_type IN ('block_ip', 'unblock_ip', 'policy_evaluation'))"
    )
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_execution_status_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_execution_status_valid "
        "CHECK (execution_status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', "
        "'pending_approval', 'approved', 'rejected', 'not_applicable'))"
    )
    op.create_check_constraint(
        "decision_type_valid",
        "response_actions",
        "decision_type IS NULL OR decision_type IN ('no_action', 'ignore', 'log_only', "
        "'create_incident', 'require_approval', 'recommend_block', 'recommend_unblock')",
    )
    op.create_index(
        "ix_response_actions_policy_id", "response_actions", ["policy_id"], unique=False
    )
    op.create_index(
        "ix_response_actions_alert_id", "response_actions", ["alert_id"], unique=False
    )
    op.create_index(
        "ix_response_actions_decision_type",
        "response_actions",
        ["decision_type"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_response_actions_decision_type", table_name="response_actions")
    op.drop_index("ix_response_actions_alert_id", table_name="response_actions")
    op.drop_index("ix_response_actions_policy_id", table_name="response_actions")
    op.drop_constraint("ck_response_actions_decision_type_valid", "response_actions", type_="check")
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_execution_status_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_execution_status_valid "
        "CHECK (execution_status IN ('pending', 'running', 'succeeded', 'failed', 'skipped'))"
    )
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_action_type_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_action_type_valid "
        "CHECK (action_type IN ('block_ip', 'unblock_ip'))"
    )
    op.alter_column("response_actions", "target_ip", nullable=False)
    op.alter_column("response_actions", "incident_id", nullable=False)
    op.drop_constraint("uq_response_actions_dedupe_key", "response_actions", type_="unique")
    op.drop_column("response_actions", "dedupe_key")
    op.drop_column("response_actions", "evaluation_details")
    op.drop_column("response_actions", "reason")
    op.drop_column("response_actions", "decision_type")
    op.drop_column("response_actions", "alert_id")
    op.drop_column("response_actions", "policy_id")

    op.execute("ALTER TABLE policies DROP CONSTRAINT ck_policies_action_type_valid")
    op.execute(
        "ALTER TABLE policies ADD CONSTRAINT ck_policies_action_type_valid "
        "CHECK (action_type IN ('block_ip', 'unblock_ip'))"
    )
    op.drop_index("ix_policies_priority", table_name="policies")
    op.drop_constraint("ck_policies_version_positive", "policies", type_="check")
    op.drop_constraint("ck_policies_cooldown_non_negative", "policies", type_="check")
    op.drop_constraint("ck_policies_priority_range", "policies", type_="check")
    op.drop_column("policies", "last_triggered_at")
    op.drop_column("policies", "version")
    op.drop_column("policies", "cooldown_seconds")
    op.drop_column("policies", "excluded_destination_ips")
    op.drop_column("policies", "excluded_source_ips")
    op.drop_column("policies", "conditions")
    op.drop_column("policies", "policy_category")
    op.drop_column("policies", "priority")
