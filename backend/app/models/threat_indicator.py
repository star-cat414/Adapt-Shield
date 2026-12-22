"""Locally managed threat indicators (Phase 11).

Indicators come from local telemetry sync or manual analyst entry only.
External providers are intentionally absent; if added later they must be
backend-only, opt-in, and never receive private lab telemetry.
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
    from app.models.user import User


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('ip', 'domain', 'url', 'hash')",
            name="kind_valid",
        ),
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="confidence_valid",
        ),
        UniqueConstraint("kind", "value", name="uq_threat_indicators_kind_value"),
        Index("ix_threat_indicators_kind", "kind"),
        Index("ix_threat_indicators_category", "category"),
        Index("ix_threat_indicators_last_seen", "last_seen"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    confidence: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="manual")
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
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
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
        onupdate=utc_now,
    )

    created_by_user: Mapped[User | None] = relationship()
