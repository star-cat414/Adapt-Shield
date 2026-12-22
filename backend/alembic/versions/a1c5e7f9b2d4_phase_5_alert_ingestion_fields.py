"""phase 5 alert ingestion fields

Revision ID: a1c5e7f9b2d4
Revises: b7c1e4f2a9d0
Create Date: 2026-12-09 14:00:00.000000

Adds optional, nullable source-specific columns to ``alerts`` (Phase 5):
``source_type``, ``alert_category``, ``rule_groups``, ``http_method``,
``http_status_code`` and ``request_path``. Every new column is nullable and has
no server default, so existing alert rows remain valid and unchanged; the full
original document is still preserved in ``raw_alert``. Rows ingested before
this migration keep ``NULL`` for the new fields (they can be derived from
``raw_alert`` when displayed). The downgrade drops the columns and index.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a1c5e7f9b2d4"
down_revision: str | Sequence[str] | None = "b7c1e4f2a9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("source_type", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "alerts",
        sa.Column("alert_category", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "alerts",
        sa.Column(
            "rule_groups",
            sa.dialects.postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "alerts",
        sa.Column("http_method", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "alerts",
        sa.Column("http_status_code", sa.Integer(), nullable=True),
    )
    op.add_column(
        "alerts",
        sa.Column("request_path", sa.Text(), nullable=True),
    )
    op.create_check_constraint(
        "http_status_code_range",
        "alerts",
        "http_status_code IS NULL OR http_status_code BETWEEN 100 AND 599",
    )
    op.create_index(
        "ix_alerts_source_type",
        "alerts",
        ["source_type"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_alerts_source_type", table_name="alerts")
    op.drop_constraint("http_status_code_range", "alerts", type_="check")
    op.drop_column("alerts", "request_path")
    op.drop_column("alerts", "http_status_code")
    op.drop_column("alerts", "http_method")
    op.drop_column("alerts", "rule_groups")
    op.drop_column("alerts", "alert_category")
    op.drop_column("alerts", "source_type")
