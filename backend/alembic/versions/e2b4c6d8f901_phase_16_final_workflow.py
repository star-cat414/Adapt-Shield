"""phase 16 final workflow (reputation, whitelist, telegram, correlation)

Revision ID: e2b4c6d8f901
Revises: d4a6b8c3e5f7
Create Date: 2026-12-10 12:00:00.000000

Additive Phase 16 changes only:

* creates ``ip_reputation_cache`` (backend-only VirusTotal verdict cache),
* creates ``ip_whitelist`` (analyst-managed IP/CIDR suppression list),
* creates ``notification_deliveries`` (Telegram delivery audit; no secrets),
* adds nullable correlation metadata columns + an index to ``incidents``.

No existing rows are modified or dropped. Downgrade removes only the Phase 16
objects/columns.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "e2b4c6d8f901"
down_revision: str | Sequence[str] | None = "d4a6b8c3e5f7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ip_reputation_cache",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("ip_address", postgresql.INET(), nullable=False),
        sa.Column("malicious_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("harmless_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("suspicious_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "reputation", sa.String(length=16), nullable=False, server_default="unknown"
        ),
        sa.Column("verdict", sa.String(length=32), nullable=True),
        sa.Column(
            "source", sa.String(length=32), nullable=False, server_default="virustotal"
        ),
        sa.Column("raw_stats", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error_class", sa.String(length=64), nullable=True),
        sa.Column(
            "checked_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "reputation IN ('malicious', 'low_risk', 'unknown')",
            name=op.f("ck_ip_reputation_cache_reputation_valid"),
        ),
        sa.CheckConstraint(
            "malicious_count >= 0 AND harmless_count >= 0 AND suspicious_count >= 0",
            name=op.f("ck_ip_reputation_cache_counts_non_negative"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ip_reputation_cache")),
        sa.UniqueConstraint("ip_address", name=op.f("uq_ip_reputation_cache_ip_address")),
    )
    op.create_index(
        "ix_ip_reputation_expires_at",
        "ip_reputation_cache",
        ["expires_at"],
        unique=False,
    )

    op.create_table(
        "ip_whitelist",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("value", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_by_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "kind IN ('ip', 'cidr')", name=op.f("ck_ip_whitelist_kind_valid")
        ),
        sa.CheckConstraint(
            "length(trim(value)) > 0", name=op.f("ck_ip_whitelist_value_not_blank")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ip_whitelist")),
        sa.UniqueConstraint("value", name=op.f("uq_ip_whitelist_value")),
    )
    op.create_index("ix_ip_whitelist_active", "ip_whitelist", ["is_active"], unique=False)
    op.create_index(
        "ix_ip_whitelist_expires_at", "ip_whitelist", ["expires_at"], unique=False
    )

    op.create_table(
        "notification_deliveries",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("channel", sa.String(length=16), nullable=False),
        sa.Column("dedupe_key", sa.String(length=255), nullable=False),
        sa.Column("notification_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error_class", sa.String(length=64), nullable=True),
        sa.Column(
            "attempted_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "channel IN ('telegram')",
            name=op.f("ck_notification_deliveries_channel_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('sent', 'failed', 'disabled', 'skipped')",
            name=op.f("ck_notification_deliveries_status_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
        sa.UniqueConstraint(
            "channel",
            "dedupe_key",
            name="uq_notification_deliveries_channel_dedupe",
        ),
    )
    op.create_index(
        "ix_notification_deliveries_created_at",
        "notification_deliveries",
        ["created_at"],
        unique=False,
    )

    op.add_column("incidents", sa.Column("correlation_key", sa.String(length=128), nullable=True))
    op.add_column("incidents", sa.Column("correlation_reason", sa.Text(), nullable=True))
    op.add_column(
        "incidents",
        sa.Column(
            "correlation_metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.add_column(
        "incidents",
        sa.Column(
            "auto_created", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )
    op.create_index(
        "ix_incidents_correlation_key", "incidents", ["correlation_key"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_incidents_correlation_key", table_name="incidents")
    op.drop_column("incidents", "auto_created")
    op.drop_column("incidents", "correlation_metadata")
    op.drop_column("incidents", "correlation_reason")
    op.drop_column("incidents", "correlation_key")

    op.drop_index(
        "ix_notification_deliveries_created_at", table_name="notification_deliveries"
    )
    op.drop_table("notification_deliveries")

    op.drop_index("ix_ip_whitelist_expires_at", table_name="ip_whitelist")
    op.drop_index("ix_ip_whitelist_active", table_name="ip_whitelist")
    op.drop_table("ip_whitelist")

    op.drop_index("ix_ip_reputation_expires_at", table_name="ip_reputation_cache")
    op.drop_table("ip_reputation_cache")
