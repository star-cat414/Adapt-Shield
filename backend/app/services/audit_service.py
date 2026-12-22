"""Audit-log helpers.

Audit records are append-only from the application's perspective. Helpers never accept or
serialize passwords, password hashes, JWTs or signing secrets.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any
from uuid import UUID

from fastapi import Request
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog

logger = logging.getLogger("air.audit")

_SENSITIVE_KEY_PARTS = (
    "password",
    "hashed",
    "token",
    "secret",
    "authorization",
    "cookie",
)


def safe_client_ip(request: Request) -> str | None:
    """Return the direct peer address only when it is a valid IPv4/IPv6 address.

    ``X-Forwarded-For`` is deliberately ignored because the deployment does not yet have a
    trusted proxy configuration.
    """

    host = request.client.host if request.client else None
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


def _safe_details(details: dict[str, Any] | None) -> dict[str, Any] | None:
    if not details:
        return None
    safe: dict[str, Any] = {}
    for key, value in details.items():
        lowered = key.lower()
        if any(part in lowered for part in _SENSITIVE_KEY_PARTS):
            continue
        safe[key] = value
    return safe or None


def record_audit(
    session: Session,
    *,
    action: str,
    resource_type: str,
    user_id: UUID | None = None,
    resource_id: str | UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Stage an audit row on the current transaction.

    The caller commits. Failures are logged without details and do not expose credentials.
    """

    entry = AuditLog(
        user_id=user_id,
        action=action[:128],
        resource_type=resource_type[:64],
        resource_id=str(resource_id)[:128] if resource_id is not None else None,
        ip_address=ip_address,
        details=_safe_details(details),
    )
    session.add(entry)
    return entry


def record_audit_safely(
    session: Session,
    *,
    action: str,
    resource_type: str,
    user_id: UUID | None = None,
    resource_id: str | UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Best-effort audit write for security events that must not break the response path."""

    try:
        record_audit(
            session,
            action=action,
            resource_type=resource_type,
            user_id=user_id,
            resource_id=resource_id,
            ip_address=ip_address,
            details=details,
        )
        session.commit()
    except Exception:  # noqa: BLE001 - auditing must not leak internals or mask auth
        session.rollback()
        logger.warning("Audit write failed for action=%s", action)
