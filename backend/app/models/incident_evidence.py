"""Evidence references attached to an incident (Phase 11).

Evidence is metadata only — validated references (alert UUIDs, IPs, log
references, URLs, hashes…). No files are uploaded or executed.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.incident import Incident
    from app.models.user import User


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('alert_ref', 'ip', 'domain', 'url', 'hash', 'log_ref', 'suricata_ref', 'nginx_ref', 'other')",
            name="kind_valid",
        ),
        UniqueConstraint("incident_id", "kind", "reference", name="uq_incident_evidence_ref"),
        Index("ix_incident_evidence_incident_id", "incident_id"),
        Index("ix_incident_evidence_kind", "kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    reference: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )

    incident: Mapped[Incident] = relationship(back_populates="evidence_items")
    created_by_user: Mapped[User | None] = relationship()
