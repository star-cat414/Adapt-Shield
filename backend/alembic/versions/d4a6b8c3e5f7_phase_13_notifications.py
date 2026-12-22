"""phase 13 notifications and preferences

Revision ID: d4a6b8c3e5f7
Revises: f8b3d9e2c6a4
Create Date: 2026-12-09 19:00:00.000000

Additive Phase 13 changes:

* creates ``notifications`` (per-recipient in-app notification center records)
  with a unique (recipient, dedupe_key) idempotency constraint and indexes on
  (recipient, created_at) and (recipient, read_at),
* creates ``notification_preferences`` (one row per user; email defaults off).

Existing rows are untouched. Downgrade drops both tables.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d4a6b8c3e5f7"
down_revision: str | Sequence[str] | None = "f8b3d9e2c6a4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "notifications",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column(
            "recipient_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column(
            "severity", sa.String(length=16), nullable=False, server_default="informational"
        ),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("related_entity_type", sa.String(length=32), nullable=True),
        sa.Column("related_entity_id", sa.String(length=128), nullable=True),
        sa.Column("dedupe_key", sa.String(length=255), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "category IN ('alert', 'incident', 'response', 'system')",
            name=op.f("ck_notifications_category_valid"),
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational')",
            name=op.f("ck_notifications_severity_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notifications")),
        sa.UniqueConstraint(
            "recipient_id", "dedupe_key", name="uq_notifications_recipient_dedupe"
        ),
    )
    op.create_index(
        "ix_notifications_recipient_created",
        "notifications",
        ["recipient_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_notifications_recipient_read",
        "notifications",
        ["recipient_id", "read_at"],
        unique=False,
    )
    op.create_index("ix_notifications_category", "notifications", ["category"], unique=False)

    op.create_table(
        "notification_preferences",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("alert_critical", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("alert_high", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("incident_events", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "response_approvals", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column(
            "response_executions", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("system_health", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("email_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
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
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_notification_preferences")),
    )


def downgrade() -> None:
    op.drop_table("notification_preferences")
    op.drop_index("ix_notifications_category", table_name="notifications")
    op.drop_index("ix_notifications_recipient_read", table_name="notifications")
    op.drop_index("ix_notifications_recipient_created", table_name="notifications")
    op.drop_table("notifications")
