"""Blocked IP records.

This table is an audit-friendly record of requested/accepted blocks. It never executes
firewall commands; the future firewall helper is a separate, allow-listed service.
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
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.incident import Incident


class BlockedIP(Base):
    __tablename__ = "blocked_ips"
    __table_args__ = (
        CheckConstraint(
            "source IN ('manual', 'automatic', 'policy')",
            name="source_valid",
        ),
        CheckConstraint(
            "status IN ('active', 'expired', 'unblocked')",
            name="status_valid",
        ),
        CheckConstraint(
            "expires_at IS NULL OR expires_at > blocked_at",
            name="expiry_after_block",
        ),
        Index("ix_blocked_ips_ip_address", "ip_address"),
        Index("ix_blocked_ips_status", "status"),
        Index("ix_blocked_ips_expires_at", "expires_at"),
        Index("ix_blocked_ips_incident_id", "incident_id"),
        # PostgreSQL enforces one active block per IP while retaining historical rows.
        Index(
            "uq_blocked_ips_active_ip",
            "ip_address",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    ip_address: Mapped[str] = mapped_column(INET, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="manual",
        server_default=text("'manual'"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default=text("'active'"),
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="RESTRICT"),
        nullable=True,
    )
    blocked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    unblocked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )

    incident: Mapped[Incident | None] = relationship(
        back_populates="blocked_ips",
    )
