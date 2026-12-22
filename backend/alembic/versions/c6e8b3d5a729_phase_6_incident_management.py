"""phase 6 incident management

Revision ID: c6e8b3d5a729
Revises: a1c5e7f9b2d4
Create Date: 2026-12-09 15:00:00.000000

Extends the Phase 2 ``incidents`` table for the Phase 6 lifecycle:

* replaces the status check constraint with the Phase 6 lifecycle
  (``new``, ``open``, ``investigating``, ``resolved``, ``closed``). The old
  ``contained`` value is retired; it was never used by application code and
  the incidents table contained no such rows when this migration was written.
* adds a PostgreSQL sequence (``incident_number_seq``) used to generate
  concurrency-safe human-readable incident numbers (``INC-<year>-<seq>``)
  without count-then-increment races. Numbers may skip after rollbacks,
  which is expected for sequences.
* adds optional nullable columns: ``incident_number`` (unique),
  ``destination_ip``, ``protocol``, ``detection_source``,
  ``resolution_summary``, ``closed_at``, ``created_by_id``, ``updated_by_id``.
* creates the append-only ``incident_notes`` table (one-to-many from
  incidents; author FK is SET NULL so notes survive user deletion).

Everything is additive apart from the status check replacement. Downgrade
restores the previous constraint and drops the new objects.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "c6e8b3d5a729"
down_revision: str | Sequence[str] | None = "a1c5e7f9b2d4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE SEQUENCE incident_number_seq")

    op.add_column(
        "incidents",
        sa.Column("incident_number", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("destination_ip", postgresql.INET(), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("protocol", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("detection_source", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("resolution_summary", sa.Text(), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column(
            "created_by_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "incidents",
        sa.Column(
            "updated_by_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_unique_constraint(
        "uq_incidents_incident_number", "incidents", ["incident_number"]
    )

    # Raw SQL: op.drop/create_constraint would re-apply the metadata naming
    # convention and double-prefix this existing constraint name.
    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_status_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_status_valid "
        "CHECK (status IN ('new', 'open', 'investigating', 'resolved', 'closed'))"
    )

    op.create_table(
        "incident_notes",
        sa.Column(
            "id",
            sa.Uuid(),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "author_user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("content", sa.Text(), nullable=False),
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
            "length(btrim(content)) BETWEEN 1 AND 5000",
            name=op.f("ck_incident_notes_content_length"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_notes")),
    )
    op.create_index(
        "ix_incident_notes_incident_id",
        "incident_notes",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        "ix_incident_notes_created_at",
        "incident_notes",
        ["created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_incident_notes_created_at", table_name="incident_notes")
    op.drop_index("ix_incident_notes_incident_id", table_name="incident_notes")
    op.drop_table("incident_notes")

    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_status_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_status_valid "
        "CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed'))"
    )

    op.drop_constraint("uq_incidents_incident_number", "incidents", type_="unique")
    op.drop_column("incidents", "updated_by_id")
    op.drop_column("incidents", "created_by_id")
    op.drop_column("incidents", "closed_at")
    op.drop_column("incidents", "resolution_summary")
    op.drop_column("incidents", "detection_source")
    op.drop_column("incidents", "protocol")
    op.drop_column("incidents", "destination_ip")
    op.drop_column("incidents", "incident_number")
    op.execute("DROP SEQUENCE incident_number_seq")
