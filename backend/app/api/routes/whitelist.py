"""Phase 16 whitelist management routes.

Reads require ``whitelist:read``; create/update/deactivate require
``whitelist:manage`` (Administrator). Every mutation is audited. Whitelist
entries only suppress response recommendations — they never execute actions.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.whitelist import (
    WhitelistEntryCreate,
    WhitelistEntryRead,
    WhitelistEntryUpdate,
    WhitelistListResponse,
)
from app.services import whitelist_service
from app.services.audit_service import safe_client_ip

router = APIRouter(prefix="/whitelist", tags=["whitelist"])


@router.get("", response_model=WhitelistListResponse, summary="List whitelist entries")
def list_whitelist(
    active_only: bool = Query(default=False),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.WHITELIST_READ)),
) -> WhitelistListResponse:
    return whitelist_service.list_entries(session, active_only=active_only)


@router.post("", response_model=WhitelistEntryRead, summary="Create a whitelist entry")
def create_whitelist_entry(
    payload: WhitelistEntryCreate,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WHITELIST_MANAGE)),
) -> WhitelistEntryRead:
    entry = whitelist_service.create_entry(
        session, payload, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return entry


@router.patch(
    "/{entry_id}",
    response_model=WhitelistEntryRead,
    summary="Update a whitelist entry",
)
def update_whitelist_entry(
    entry_id: uuid.UUID,
    payload: WhitelistEntryUpdate,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WHITELIST_MANAGE)),
) -> WhitelistEntryRead:
    entry = whitelist_service.update_entry(
        session, entry_id, payload, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return entry


@router.delete(
    "/{entry_id}",
    response_model=WhitelistEntryRead,
    summary="Deactivate a whitelist entry",
)
def deactivate_whitelist_entry(
    entry_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WHITELIST_MANAGE)),
) -> WhitelistEntryRead:
    entry = whitelist_service.deactivate_entry(
        session, entry_id, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return entry
