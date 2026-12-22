"""Policy definitions for the future policy engine.

Policies describe thresholds and intended actions. No policy is evaluated or executed in
this phase.
"""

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
    Integer,
    SmallInteger,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.user import User


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (
        CheckConstraint(
            "severity_threshold BETWEEN 0 AND 15",
            name="severity_threshold_range",
        ),
        CheckConstraint("max_alert_count >= 1", name="max_alert_count_positive"),
        CheckConstraint(
            "time_window_seconds >= 1",
            name="time_window_positive",
        ),
        CheckConstraint(
            "action_type IN ('block_ip', 'unblock_ip', 'log_only', 'ignore', 'create_incident')",
            name="action_type_valid",
        ),
        CheckConstraint("priority BETWEEN 0 AND 1000", name="priority_range"),
        CheckConstraint(
            "cooldown_seconds IS NULL OR cooldown_seconds >= 0",
            name="cooldown_non_negative",
        ),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint(
            "block_duration_seconds IS NULL OR block_duration_seconds >= 0",
            name="block_duration_non_negative",
        ),
        Index("ix_policies_is_enabled", "is_enabled"),
        Index("ix_policies_priority", "priority"),
        Index("ix_policies_created_by", "created_by"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity_threshold: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    max_alert_count: Mapped[int] = mapped_column(Integer, nullable=False)
    time_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    requires_approval: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    # Phase 7 engine extensions. `conditions` is a validated declarative JSON
    # document (never executable code); the legacy threshold columns remain
    # the fallback when a specific condition is absent. Higher priority is
    # evaluated first; ties break by created_at/id (see policy evaluator).
    priority: Mapped[int] = mapped_column(
        Integer, nullable=False, default=100, server_default=text("100")
    )
    policy_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    conditions: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    excluded_source_ips: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    excluded_destination_ips: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    cooldown_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    last_triggered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Phase 9: temporary-block duration for block_ip policies. NULL falls
    # back to RESPONSE_DEFAULT_BLOCK_SECONDS; 0 means no automatic expiry.
    block_duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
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

    created_by_user: Mapped[User | None] = relationship(
        back_populates="created_policies",
    )
