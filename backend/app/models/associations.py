"""Association tables for many-to-many relationships.

These tables hold links only. Deleting a link must never delete the linked security
record itself, so both foreign keys cascade only the association row.
"""

from sqlalchemy import Column, DateTime, ForeignKey, Index, Table, Uuid, func

from app.db.base import Base

user_roles = Table(
    "user_roles",
    Base.metadata,
    Column(
        "user_id",
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "role_id",
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Index("ix_user_roles_role_id", "role_id"),
)

incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column(
        "incident_id",
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "alert_id",
        Uuid(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "linked_at",
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    ),
    Index("ix_incident_alerts_alert_id", "alert_id"),
)
