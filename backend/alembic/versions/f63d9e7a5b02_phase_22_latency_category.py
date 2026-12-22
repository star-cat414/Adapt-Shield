"""phase 22 allow latency notification category

Revision ID: f63d9e7a5b02
Revises: e52c8d6f4a91
Create Date: 2026-12-17

Expands the notifications.category check constraint to include ``latency``
(used by response-time alerts). Existing rows are untouched.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "f63d9e7a5b02"
down_revision: str | Sequence[str] | None = "e52c8d6f4a91"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE notifications DROP CONSTRAINT ck_notifications_category_valid")
    op.execute(
        "ALTER TABLE notifications ADD CONSTRAINT ck_notifications_category_valid "
        "CHECK (category IN ('alert', 'incident', 'response', 'system', 'latency'))"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE notifications DROP CONSTRAINT ck_notifications_category_valid")
    op.execute(
        "ALTER TABLE notifications ADD CONSTRAINT ck_notifications_category_valid "
        "CHECK (category IN ('alert', 'incident', 'response', 'system'))"
    )
