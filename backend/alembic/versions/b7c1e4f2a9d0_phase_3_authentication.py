"""phase 3 authentication and case-insensitive identity indexes

Revision ID: b7c1e4f2a9d0
Revises: d33b2a9756ae
Create Date: 2026-12-08 23:15:00.000000

Adds authentication metadata to ``users`` and case-insensitive unique indexes for
usernames and email addresses. The new columns are nullable, so existing user rows remain
valid. The unique indexes will fail to build if the database already contains usernames or
email addresses that differ only by case; resolve those rows before applying this migration.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b7c1e4f2a9d0"
down_revision: str | Sequence[str] | None = "d33b2a9756ae"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True),
    )

    # Functional unique indexes are not portable to every database, which is acceptable:
    # this project deliberately targets PostgreSQL only.
    op.execute(
        "CREATE UNIQUE INDEX uq_users_username_lower "
        "ON users (lower(username))"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_users_email_lower "
        "ON users (lower(email))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_users_email_lower")
    op.execute("DROP INDEX IF EXISTS uq_users_username_lower")
    op.drop_column("users", "password_changed_at")
    op.drop_column("users", "last_login_at")
