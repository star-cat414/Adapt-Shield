"""phase 19 security testing center tables

Revision ID: c3f9a8e1b742
Revises: b7a1c9d4e2f0
Create Date: 2026-12-17

Additive only: scan_jobs + scan_results for the Security Testing Center.
No existing tables or rows are modified. Downgrade drops the new tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "c3f9a8e1b742"
down_revision: str | Sequence[str] | None = "b7a1c9d4e2f0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("tool", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="queued"),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("profile", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("config", JSONB(), nullable=False, server_default="{}"),
        sa.Column("analyst_id", sa.Uuid(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("duration_seconds", sa.Float(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("tool IN ('ping', 'nmap', 'nikto', 'hydra')", name="scan_tool_valid"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'stopped', 'timeout')",
            name="scan_status_valid",
        ),
        sa.ForeignKeyConstraint(["analyst_id"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_jobs_status", "scan_jobs", ["status"])
    op.create_index("ix_scan_jobs_tool", "scan_jobs", ["tool"])
    op.create_index("ix_scan_jobs_created_at", "scan_jobs", ["created_at"])
    op.create_index("ix_scan_jobs_analyst_id", "scan_jobs", ["analyst_id"])

    op.create_table(
        "scan_results",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("tool", sa.String(length=16), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False, server_default="finding"),
        sa.Column("label", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("data", JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["job_id"], ["scan_jobs.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_results_job_id", "scan_results", ["job_id"])
    op.create_index("ix_scan_results_created_at", "scan_results", ["created_at"])


def downgrade() -> None:
    op.drop_table("scan_results")
    op.drop_table("scan_jobs")
