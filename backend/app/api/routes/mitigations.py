"""Scoped custom IP mitigations (Entities page).

Thin scoped wrappers over the existing firewall service so the frontend
has one stable contract (POST /api/mitigations/block|unblock) while all
safety semantics stay in one place: whitelist/protected-IP rejection,
dry-run awareness, UFW verification, BlockedIP sync (so the firewall
blocked-IPs list and Entities "Currently blocked" stay consistent),
expiry sweep compatibility, and audit logging for every granted and
denied attempt. No shell access: every action goes through the
restricted firewall helper.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request
from pydantic import Field, IPvAnyAddress, field_validator
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.api.routes.firewall import get_firewall_client
from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.models.user import User
from app.schemas.base import InputModel
from app.schemas.firewall import FirewallBlockResult
from app.services import firewall_service, whitelist_service
from app.services.audit_service import record_audit_safely, safe_client_ip

router = APIRouter(prefix="/mitigations", tags=["mitigations"])


def _clean_reason(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) < 10:
        raise ValueError("reason must be at least 10 characters.")
    return cleaned


class MitigationBlockRequest(InputModel):
    ip: IPvAnyAddress
    reason: str = Field(min_length=10, max_length=500)
    incident_id: uuid.UUID | None = None
    ttl_seconds: int | None = Field(default=None, ge=60, le=86_400)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return _clean_reason(value)


class MitigationUnblockRequest(InputModel):
    ip: IPvAnyAddress
    reason: str = Field(min_length=10, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return _clean_reason(value)


@router.post(
    "/block",
    response_model=FirewallBlockResult,
    summary="Block an IP (scoped mitigation; allowlist/protected-IP refusal, optional TTL)",
)
def mitigation_block(
    payload: MitigationBlockRequest,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    canonical = str(payload.ip)
    if whitelist_service.match_ip(session, canonical).matched:
        record_audit_safely(
            session,
            action="mitigation.block_denied",
            resource_type="blocked_ip",
            resource_id=canonical,
            user_id=user.id,
            ip_address=safe_client_ip(request),
            details={"target_ip": canonical, "category": "whitelisted"},
        )
        session.commit()
        raise BusinessRuleError("The address is allowlisted/whitelisted; block was refused.")
    expires_at = (
        datetime.now(UTC) + timedelta(seconds=payload.ttl_seconds)
        if payload.ttl_seconds
        else None
    )
    result = firewall_service.block_ip(
        session,
        client,
        actor=user,
        ip=canonical,
        reason=payload.reason,
        incident_id=payload.incident_id,
        expires_at=expires_at,
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result


@router.post(
    "/unblock",
    response_model=FirewallBlockResult,
    summary="Unblock an IP (scoped mitigation)",
)
def mitigation_unblock(
    payload: MitigationUnblockRequest,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    result = firewall_service.unblock_ip(
        session,
        client,
        actor=user,
        ip=str(payload.ip),
        reason=payload.reason,
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result
