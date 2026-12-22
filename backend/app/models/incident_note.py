"""Investigation notes attached to an incident (Phase 6).

Notes are append-only from the application's perspective: there are no update
or delete endpoints, so the historical investigation record cannot be quietly
rewritten. Deleting a user sets ``author_user_id`` to NULL (the note itself is
preserved); deleting an incident cascades to its notes.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.base import utc_now

if TYPE_CHECKING:
    from app.models.incident import Incident
    from app.models.user import User


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    __table_args__ = (
        CheckConstraint(
            "length(btrim(content)) BETWEEN 1 AND 5000",
            name="content_length",
        ),
        CheckConstraint(
            "kind IN ('note', 'finding', 'false_positive')",
            name="kind_valid",
        ),
        Index("ix_incident_notes_incident_id", "incident_id"),
        Index("ix_incident_notes_created_at", "created_at"),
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
    author_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    # Phase 11: note classification (general note, investigation finding, or
    # the explanation recorded when marking an incident false positive).
    kind: Mapped[str] = mapped_column(
        String(32), nullable=False, default="note", server_default=text("'note'")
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

    incident: Mapped[Incident] = relationship(back_populates="notes")
    author: Mapped[User | None] = relationship(back_populates="incident_notes")
