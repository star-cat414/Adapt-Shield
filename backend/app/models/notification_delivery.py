"""Out-of-band notification delivery attempts (Phase 16).

Telegram (and any future channel) delivery is recorded separately from the
in-app notification so a failed external delivery never breaks the workflow
and the outcome is auditable. No token or chat id is stored here.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.base import utc_now


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        CheckConstraint(
            "channel IN ('telegram')",
            name="channel_valid",
        ),
        CheckConstraint(
            "status IN ('sent', 'failed', 'disabled', 'skipped')",
            name="status_valid",
        ),
        UniqueConstraint(
            "channel", "dedupe_key", name="uq_notification_deliveries_channel_dedupe"
        ),
        Index("ix_notification_deliveries_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    channel: Mapped[str] = mapped_column(String(16), nullable=False, default="telegram")
    dedupe_key: Mapped[str] = mapped_column(String(255), nullable=False)
    notification_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
