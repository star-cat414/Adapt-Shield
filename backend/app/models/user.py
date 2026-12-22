"""User model.

Only Argon2id password hashes are stored. Authorization is derived from database roles on
every request; no role or user identifier supplied by the client is trusted.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Index, String, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.associations import user_roles
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.audit_log import AuditLog
    from app.models.incident import Incident
    from app.models.incident_note import IncidentNote
    from app.models.policy import Policy
    from app.models.response_action import ResponseAction
    from app.models.role import Role


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        # Case-insensitive uniqueness prevents "Admin" and "admin" from coexisting while
        # preserving the display casing the administrator chose.
        Index("uq_users_username_lower", text("lower(username)"), unique=True),
        Index("uq_users_email_lower", text("lower(email)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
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
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    roles: Mapped[list[Role]] = relationship(
        secondary=user_roles,
        back_populates="users",
        lazy="selectin",
    )
    incidents: Mapped[list[Incident]] = relationship(
        back_populates="assigned_user",
        foreign_keys="Incident.assigned_user_id",
        passive_deletes=True,
    )
    incident_notes: Mapped[list[IncidentNote]] = relationship(
        back_populates="author",
        passive_deletes=True,
    )
    audit_logs: Mapped[list[AuditLog]] = relationship(
        back_populates="user",
        passive_deletes=True,
    )
    created_policies: Mapped[list[Policy]] = relationship(
        back_populates="created_by_user",
        passive_deletes=True,
    )
    response_actions: Mapped[list[ResponseAction]] = relationship(
        back_populates="requested_by_user",
        foreign_keys="ResponseAction.requested_by",
        passive_deletes=True,
    )
