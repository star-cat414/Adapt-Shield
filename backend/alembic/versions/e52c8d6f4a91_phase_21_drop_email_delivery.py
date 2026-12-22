"""phase 21 remove email delivery preference

Revision ID: e52c8d6f4a91
Revises: d41b7c5e9a03
Create Date: 2026-12-17

Drops ``notification_preferences.email_enabled``. The user-info ``email``
column, historical notifications, and Telegram delivery records are retained.
Numeric notification preferences and in-app delivery are unchanged.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "e52c8d6f4a91"
down_revision: str | Sequence[str] | None = "d41b7c5e9a03"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE notification_preferences "
        "DROP COLUMN IF EXISTS email_enabled"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE notification_preferences "
        "ADD COLUMN IF NOT EXISTS email_enabled BOOLEAN NOT NULL DEFAULT false"
    )
