"""phase 20 response-time latency measurements

Revision ID: d41b7c5e9a03
Revises: c3f9a8e1b742
Create Date: 2026-12-17

Additive only: latency_measurements table for real ICMP/HTTP probe history.
No existing tables or rows are modified. Downgrade drops the new table.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d41b7c5e9a03"
down_revision: str | Sequence[str] | None = "c3f9a8e1b742"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "latency_measurements",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("target_key", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("probe_type", sa.String(length=16), nullable=False),
        sa.Column("available", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("response_ms", sa.Float(), nullable=True),
        sa.Column("min_ms", sa.Float(), nullable=True),
        sa.Column("avg_ms", sa.Float(), nullable=True),
        sa.Column("max_ms", sa.Float(), nullable=True),
        sa.Column("packet_loss_pct", sa.Float(), nullable=True),
        sa.Column("packets_sent", sa.Integer(), nullable=True),
        sa.Column("packets_received", sa.Integer(), nullable=True),
        sa.Column("http_status_code", sa.Integer(), nullable=True),
        sa.Column("ttfb_ms", sa.Float(), nullable=True),
        sa.Column("dns_ms", sa.Float(), nullable=True),
        sa.Column("connect_ms", sa.Float(), nullable=True),
        sa.Column("tls_ms", sa.Float(), nullable=True),
        sa.Column("error", sa.String(length=512), nullable=True),
        sa.Column("measured_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "probe_type IN ('icmp', 'http', 'https', 'tcp')",
            name="latency_probe_type_valid",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_latency_target_ts", "latency_measurements", ["target_key", "measured_at"])
    op.create_index("ix_latency_measured_at", "latency_measurements", ["measured_at"])


def downgrade() -> None:
    op.drop_table("latency_measurements")
