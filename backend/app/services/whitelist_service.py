"""Analyst-managed IP/CIDR whitelist service (Phase 16).

Whitelist entries are a suppression control. ``match_ip`` is called before
VirusTotal and before any block recommendation; a match forces a no-action
decision and is recorded as the reason. A whitelist entry can never trigger,
authorize or escalate a firewall action.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import BusinessRuleError, ConflictError, NotFoundError
from app.models.ip_whitelist import IPWhitelist
from app.models.user import User
from app.schemas.whitelist import (
    WhitelistEntryCreate,
    WhitelistEntryRead,
    WhitelistEntryUpdate,
    WhitelistListResponse,
)
from app.services.audit_service import record_audit


@dataclass(frozen=True)
class WhitelistMatch:
    matched: bool
    entry_id: str | None = None
    value: str | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "matched": self.matched,
            "entry_id": self.entry_id,
            "value": self.value,
            "reason": self.reason,
        }


def normalize_entry(value: str) -> tuple[str, str]:
    """Return ``(canonical_value, kind)`` or raise a safe business error."""

    text = value.strip()
    if not text:
        raise BusinessRuleError("Whitelist value must not be empty.")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            return str(network), "cidr"
        return str(ipaddress.ip_address(text)), "ip"
    except ValueError as exc:
        raise BusinessRuleError("Whitelist value must be a valid IP address or CIDR.") from exc


def _active(entry: IPWhitelist, now: datetime) -> bool:
    if not entry.is_active:
        return False
    return entry.expires_at is None or entry.expires_at > now


def match_ip(session: Session, ip: str | None) -> WhitelistMatch:
    if ip is None:
        return WhitelistMatch(matched=False)
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return WhitelistMatch(matched=False)

    now = datetime.now(UTC)
    entries = session.scalars(
        select(IPWhitelist).where(IPWhitelist.is_active.is_(True))
    ).all()
    for entry in entries:
        if not _active(entry, now):
            continue
        try:
            if entry.kind == "cidr":
                if address in ipaddress.ip_network(entry.value, strict=False):
                    return WhitelistMatch(
                        matched=True,
                        entry_id=str(entry.id),
                        value=entry.value,
                        reason=entry.reason,
                    )
            elif address == ipaddress.ip_address(entry.value):
                return WhitelistMatch(
                    matched=True,
                    entry_id=str(entry.id),
                    value=entry.value,
                    reason=entry.reason,
                )
        except ValueError:
            # A malformed stored entry is ignored; it never suppresses anything
            # by accident and never enables an action.
            continue
    return WhitelistMatch(matched=False)


def to_read(entry: IPWhitelist) -> WhitelistEntryRead:
    return WhitelistEntryRead(
        id=entry.id,
        value=entry.value,
        kind=entry.kind,
        reason=entry.reason,
        is_active=entry.is_active,
        expires_at=entry.expires_at,
        created_by_id=entry.created_by_id,
        created_at=entry.created_at,
        updated_at=entry.updated_at,
    )


def list_entries(session: Session, *, active_only: bool = False) -> WhitelistListResponse:
    query = select(IPWhitelist).order_by(IPWhitelist.created_at.desc())
    if active_only:
        query = query.where(IPWhitelist.is_active.is_(True))
    rows = session.scalars(query).all()
    return WhitelistListResponse(items=[to_read(row) for row in rows], total=len(rows))


def create_entry(
    session: Session,
    payload: WhitelistEntryCreate,
    *,
    actor: User,
    ip_address: str | None,
) -> WhitelistEntryRead:
    value, kind = normalize_entry(payload.value)
    existing = session.scalar(select(IPWhitelist).where(IPWhitelist.value == value))
    if existing is not None:
        raise ConflictError("An entry with this IP/CIDR already exists.")
    entry = IPWhitelist(
        value=value,
        kind=kind,
        reason=payload.reason.strip(),
        is_active=True,
        expires_at=payload.expires_at,
        created_by_id=actor.id,
    )
    session.add(entry)
    session.flush()
    record_audit(
        session,
        action="whitelist.created",
        resource_type="ip_whitelist",
        resource_id=str(entry.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={"value": entry.value, "kind": entry.kind},
    )
    session.flush()
    return to_read(entry)


def update_entry(
    session: Session,
    entry_id: uuid.UUID,
    payload: WhitelistEntryUpdate,
    *,
    actor: User,
    ip_address: str | None,
) -> WhitelistEntryRead:
    entry = session.get(IPWhitelist, entry_id)
    if entry is None:
        raise NotFoundError("Whitelist entry not found.")
    if payload.reason is not None:
        entry.reason = payload.reason.strip()
    if payload.is_active is not None:
        entry.is_active = payload.is_active
    if payload.expires_at is not None:
        entry.expires_at = payload.expires_at
    session.flush()
    record_audit(
        session,
        action="whitelist.updated",
        resource_type="ip_whitelist",
        resource_id=str(entry.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={"value": entry.value, "is_active": entry.is_active},
    )
    session.flush()
    return to_read(entry)


def deactivate_entry(
    session: Session,
    entry_id: uuid.UUID,
    *,
    actor: User,
    ip_address: str | None,
) -> WhitelistEntryRead:
    entry = session.get(IPWhitelist, entry_id)
    if entry is None:
        raise NotFoundError("Whitelist entry not found.")
    entry.is_active = False
    session.flush()
    record_audit(
        session,
        action="whitelist.deactivated",
        resource_type="ip_whitelist",
        resource_id=str(entry.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={"value": entry.value},
    )
    session.flush()
    return to_read(entry)
