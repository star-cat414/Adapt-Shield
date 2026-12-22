"""phase 11 incident investigation and threat intelligence

Revision ID: f8b3d9e2c6a4
Revises: e9a2f7c5d8b1
Create Date: 2026-12-09 18:00:00.000000

Additive Phase 11 changes:

* expands incident ``severity`` check with ``informational`` and the
  ``status`` check with ``contained`` and ``false_positive`` (``open`` is
  retained for Phase 6 compatibility),
* adds ``incident_notes.kind`` (``note``/``finding``/``false_positive``),
* creates ``incident_evidence`` (validated metadata references only — no
  file uploads) with a unique (incident, kind, reference) constraint,
* creates ``threat_indicators`` (local/manual IOC records) with a unique
  (kind, value) constraint.

Existing rows are untouched (new columns default sensibly). Downgrade drops
the new tables/columns and restores the Phase 9 checks — delete rows using
the new status/severity/evidence values first.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f8b3d9e2c6a4"
down_revision: str | Sequence[str] | None = "e9a2f7c5d8b1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_severity_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_severity_valid "
        "CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical'))"
    )
    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_status_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_status_valid "
        "CHECK (status IN ('new', 'open', 'investigating', 'contained', 'resolved', 'closed', 'false_positive'))"
    )

    op.add_column(
        "incident_notes",
        sa.Column("kind", sa.String(length=32), nullable=False, server_default="note"),
    )
    op.create_check_constraint(
        "kind_valid",
        "incident_notes",
        "kind IN ('note', 'finding', 'false_positive')",
    )

    op.create_table(
        "incident_evidence",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("reference", sa.String(length=512), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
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
        sa.CheckConstraint(
            "kind IN ('alert_ref', 'ip', 'domain', 'url', 'hash', 'log_ref', 'suricata_ref', 'nginx_ref', 'other')",
            name=op.f("ck_incident_evidence_kind_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_evidence")),
        sa.UniqueConstraint(
            "incident_id", "kind", "reference", name="uq_incident_evidence_ref"
        ),
    )
    op.create_index(
        "ix_incident_evidence_incident_id", "incident_evidence", ["incident_id"], unique=False
    )
    op.create_index("ix_incident_evidence_kind", "incident_evidence", ["kind"], unique=False)

    op.create_table(
        "threat_indicators",
        sa.Column(
            "id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=512), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="other"),
        sa.Column(
            "confidence", sa.String(length=16), nullable=False, server_default="medium"
        ),
        sa.Column("source", sa.String(length=128), nullable=False, server_default="manual"),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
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
            "kind IN ('ip', 'domain', 'url', 'hash')",
            name=op.f("ck_threat_indicators_kind_valid"),
        ),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name=op.f("ck_threat_indicators_confidence_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threat_indicators")),
        sa.UniqueConstraint("kind", "value", name="uq_threat_indicators_kind_value"),
    )
    op.create_index("ix_threat_indicators_kind", "threat_indicators", ["kind"], unique=False)
    op.create_index(
        "ix_threat_indicators_category", "threat_indicators", ["category"], unique=False
    )
    op.create_index(
        "ix_threat_indicators_last_seen", "threat_indicators", ["last_seen"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_threat_indicators_last_seen", table_name="threat_indicators")
    op.drop_index("ix_threat_indicators_category", table_name="threat_indicators")
    op.drop_index("ix_threat_indicators_kind", table_name="threat_indicators")
    op.drop_table("threat_indicators")
    op.drop_index("ix_incident_evidence_kind", table_name="incident_evidence")
    op.drop_index("ix_incident_evidence_incident_id", table_name="incident_evidence")
    op.drop_table("incident_evidence")
    op.drop_constraint("ck_incident_notes_kind_valid", "incident_notes", type_="check")
    op.drop_column("incident_notes", "kind")
    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_status_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_status_valid "
        "CHECK (status IN ('new', 'open', 'investigating', 'resolved', 'closed'))"
    )
    op.execute("ALTER TABLE incidents DROP CONSTRAINT ck_incidents_severity_valid")
    op.execute(
        "ALTER TABLE incidents ADD CONSTRAINT ck_incidents_severity_valid "
        "CHECK (severity IN ('low', 'medium', 'high', 'critical'))"
    )
