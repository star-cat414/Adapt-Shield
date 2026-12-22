"""Response action audit records.

An action record is a request/result log. It does not execute firewall operations and it
does not grant infrastructure access.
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
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.incident import Incident
    from app.models.user import User


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        CheckConstraint(
            "action_type IN ('block_ip', 'unblock_ip', 'policy_evaluation')",
            name="action_type_valid",
        ),
        CheckConstraint(
            "execution_status IN "
            "('pending', 'running', 'succeeded', 'failed', 'skipped', "
            "'pending_approval', 'approved', 'rejected', 'not_applicable', "
            "'executing', 'unblock_pending')",
            name="execution_status_valid",
        ),
        CheckConstraint(
            "decision_type IS NULL OR decision_type IN "
            "('no_action', 'ignore', 'log_only', 'create_incident', "
            "'require_approval', 'recommend_block', 'recommend_unblock')",
            name="decision_type_valid",
        ),
        CheckConstraint(
            "execution_mode IN ('manual', 'automatic', 'dry_run')",
            name="execution_mode_valid",
        ),
        Index("ix_response_actions_incident_id", "incident_id"),
        Index("ix_response_actions_requested_by", "requested_by"),
        Index("ix_response_actions_execution_status", "execution_status"),
        Index("ix_response_actions_created_at", "created_at"),
        Index("ix_response_actions_policy_id", "policy_id"),
        Index("ix_response_actions_alert_id", "alert_id"),
        Index("ix_response_actions_decision_type", "decision_type"),
        Index("ix_response_actions_expires_at", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    # Phase 7: policy decisions may exist before/without an incident and may
    # have no target IP (e.g. NO_ACTION, LOG_ONLY), so both links are nullable
    # for policy_evaluation rows. Legacy rows always set them.
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="RESTRICT"),
        nullable=True,
    )
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    # Phase 7 decision record fields (policy_evaluation rows only).
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("policies.id", ondelete="SET NULL"),
        nullable=True,
    )
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True,
    )
    decision_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    evaluation_details: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    dedupe_key: Mapped[str | None] = mapped_column(String(128), nullable=True, unique=True)
    execution_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    execution_mode: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="manual",
        server_default=text("'manual'"),
    )
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    # Phase 9 approval/expiration fields.
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    executed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    result: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )

    incident: Mapped[Incident] = relationship(
        back_populates="response_actions",
    )
    requested_by_user: Mapped[User | None] = relationship(
        back_populates="response_actions",
        foreign_keys="ResponseAction.requested_by",
    )
    approved_by_user: Mapped[User | None] = relationship(
        foreign_keys=[approved_by_id],
    )
