"""Incident model and its links to alerts, response actions and blocked IPs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.associations import incident_alerts
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.alert import Alert
    from app.models.blocked_ip import BlockedIP
    from app.models.incident_evidence import IncidentEvidence
    from app.models.incident_note import IncidentNote
    from app.models.response_action import ResponseAction
    from app.models.user import User


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('informational', 'low', 'medium', 'high', 'critical')",
            name="severity_valid",
        ),
        CheckConstraint(
            "status IN ('new', 'open', 'investigating', 'contained', 'resolved', 'closed', 'false_positive')",
            name="status_valid",
        ),
        Index("ix_incidents_status", "status"),
        Index("ix_incidents_severity", "severity"),
        Index("ix_incidents_source_ip", "source_ip"),
        Index("ix_incidents_first_seen", "first_seen"),
        Index("ix_incidents_assigned_user_id", "assigned_user_id"),
        Index("ix_incidents_correlation_key", "correlation_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="medium",
        server_default=text("'medium'"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="open",
        server_default=text("'open'"),
    )
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    incident_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="unknown",
        server_default=text("'unknown'"),
    )
    assigned_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # Phase 6 optional fields. All nullable so pre-Phase 6 rows remain valid;
    # the incident number is generated from a PostgreSQL sequence at creation
    # (see app/services/incident_service.py), never by count-then-increment.
    incident_number: Mapped[str | None] = mapped_column(
        String(32), nullable=True, unique=True
    )
    destination_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    detection_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    # Phase 16 automatic incident correlation metadata. Nullable so manually
    # created and pre-Phase-16 incidents remain valid.
    correlation_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    correlation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    correlation_metadata: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    auto_created: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
        onupdate=utc_now,
    )

    assigned_user: Mapped[User | None] = relationship(
        back_populates="incidents",
        foreign_keys="Incident.assigned_user_id",
    )
    alerts: Mapped[list[Alert]] = relationship(
        secondary=incident_alerts,
        back_populates="incidents",
    )
    notes: Mapped[list[IncidentNote]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    evidence_items: Mapped[list[IncidentEvidence]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    response_actions: Mapped[list[ResponseAction]] = relationship(
        back_populates="incident",
        passive_deletes=True,
    )
    blocked_ips: Mapped[list[BlockedIP]] = relationship(
        back_populates="incident",
        passive_deletes=True,
    )
