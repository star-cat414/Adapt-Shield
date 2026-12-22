"""phase 9 automated response engine

Revision ID: e9a2f7c5d8b1
Revises: d7f1a9c3b508
Create Date: 2026-12-09 17:00:00.000000

Small additive extension for the Phase 9 response engine:

* ``policies.block_duration_seconds`` (nullable, >= 0): per-policy temporary
  block duration. NULL falls back to the backend default; 0 disables expiry.
* ``response_actions.approved_by_id`` / ``approved_at`` / ``expires_at``
  (all nullable) for the approval + automatic-expiration lifecycle.
* expands the ``execution_status`` check with ``executing`` and
  ``unblock_pending``.

No existing rows are modified. Downgrade drops the new columns and restores
the Phase 7 status check (delete rows using the new statuses first).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e9a2f7c5d8b1"
down_revision: str | Sequence[str] | None = "d7f1a9c3b508"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "policies",
        sa.Column("block_duration_seconds", sa.Integer(), nullable=True),
    )
    op.create_check_constraint(
        "block_duration_non_negative",
        "policies",
        "block_duration_seconds IS NULL OR block_duration_seconds >= 0",
    )

    op.add_column(
        "response_actions",
        sa.Column(
            "approved_by_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "response_actions",
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "response_actions",
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_response_actions_expires_at",
        "response_actions",
        ["expires_at"],
        unique=False,
    )
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_execution_status_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_execution_status_valid "
        "CHECK (execution_status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', "
        "'pending_approval', 'approved', 'rejected', 'not_applicable', "
        "'executing', 'unblock_pending'))"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE response_actions DROP CONSTRAINT ck_response_actions_execution_status_valid"
    )
    op.execute(
        "ALTER TABLE response_actions ADD CONSTRAINT ck_response_actions_execution_status_valid "
        "CHECK (execution_status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', "
        "'pending_approval', 'approved', 'rejected', 'not_applicable'))"
    )
    op.drop_index("ix_response_actions_expires_at", table_name="response_actions")
    op.drop_column("response_actions", "expires_at")
    op.drop_column("response_actions", "approved_at")
    op.drop_column("response_actions", "approved_by_id")
    op.drop_constraint("ck_policies_block_duration_non_negative", "policies", type_="check")
    op.drop_column("policies", "block_duration_seconds")
