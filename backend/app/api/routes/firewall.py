"""Phase 8 firewall API routes.

Reads require `firewall:read`; test-connection/block/unblock require
`firewall:execute` (Administrator/Operator). All mutations are validated,
protected-IP checked, audited, and dry-run by default. No response ever
contains SSH configuration or credentials.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.models.user import User
from app.schemas.firewall import (
    BlockedIPListResponse,
    FirewallActionListResponse,
    FirewallActionRead,
    FirewallBlockRequest,
    FirewallBlockResult,
    FirewallHealthRead,
    FirewallRulesRead,
    FirewallStatusRead,
    FirewallUnblockRequest,
)
from app.services import firewall_service
from app.services.audit_service import record_audit_safely, safe_client_ip

router = APIRouter(prefix="/firewall", tags=["firewall"])


def get_firewall_client() -> UbuntuFirewallClient:
    return UbuntuFirewallClient.from_settings(get_settings())


@router.get("/health", response_model=FirewallHealthRead, summary="Check Ubuntu firewall integration health")
def health(
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> FirewallHealthRead:
    return firewall_service.get_health(client, settings)


@router.get("/status", response_model=FirewallStatusRead, summary="Get UFW status via the restricted helper")
def status(
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> FirewallStatusRead:
    return firewall_service.get_status(client, settings)


@router.get("/rules", response_model=FirewallRulesRead, summary="List UFW rules via the restricted helper")
def rules(
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> FirewallRulesRead:
    return firewall_service.get_rules(client, settings)


@router.get("/blocked-ips", response_model=BlockedIPListResponse, summary="List blocked IP records")
def blocked_ips(
    status: str | None = Query(default=None, pattern="^(active|expired|unblocked)$"),
    ip: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> BlockedIPListResponse:
    return firewall_service.list_blocked_ips(
        session, status=status, ip=ip, page=page, page_size=page_size
    )


@router.post("/test-connection", response_model=FirewallHealthRead, summary="Test the Ubuntu SSH/helper connection")
def test_connection(
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallHealthRead:
    health = firewall_service.get_health(client, settings)
    record_audit_safely(
        session,
        action="firewall.test_connection",
        resource_type="firewall",
        resource_id="ubuntu-ssh",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={
            "reachable": health.reachable,
            "error_category": health.error_category,
            "dry_run": health.dry_run,
        },
    )
    return health


@router.post("/block", response_model=FirewallBlockResult, summary="Block an IP via the restricted UFW helper")
def block_ip(
    payload: FirewallBlockRequest,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    result = firewall_service.block_ip(
        session,
        client,
        actor=user,
        ip=str(payload.ip),
        reason=payload.reason,
        incident_id=payload.incident_id,
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result


@router.post("/unblock", response_model=FirewallBlockResult, summary="Unblock an IP via the restricted UFW helper")
def unblock_ip(
    payload: FirewallUnblockRequest,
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


@router.get("/actions", response_model=FirewallActionListResponse, summary="List firewall actions")
def list_actions(
    action_type: Literal["block_ip", "unblock_ip"] | None = Query(default=None),
    execution_status: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> FirewallActionListResponse:
    return firewall_service.list_actions(
        session,
        action_type=action_type,
        execution_status=execution_status,
        page=page,
        page_size=page_size,
    )


@router.get("/actions/{action_id}", response_model=FirewallActionRead, summary="Get a firewall action")
def get_action(
    action_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> FirewallActionRead:
    return firewall_service.get_action(session, action_id)
