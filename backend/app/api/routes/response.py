"""Phase 9 automated-response routes.

Mode changes require `policies:manage` (Administrator). Approvals/retry
require `firewall:execute` (Administrator/Operator). Reads require
`firewall:read`.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.api.routes.firewall import get_firewall_client
from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.models.enums import ResponseMode
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.firewall import (
    FirewallBlockRequest,
    FirewallBlockResult,
    FirewallUnblockRequest,
)
from app.schemas.incident import TimelineResponse
from app.schemas.response import (
    ExpiringBlockRead,
    ExpiringBlocksResponse,
    ResponseActionListResponse,
    ResponseActionRead,
    ResponseConfigRead,
    ResponseConfigUpdate,
    ResponseStatusRead,
)
from app.services import firewall_service, whitelist_service
from app.services.audit_service import safe_client_ip
from app.services.policy_engine.evaluator import to_decision_read
from app.services.response_engine import engine as response_engine
from app.services.response_engine.config_store import set_mode
from app.schemas.policy import PolicyDecisionRead

router = APIRouter(prefix="/response", tags=["response"])


def _config_read(session: Session, settings: Settings) -> ResponseConfigRead:
    return response_engine.config_to_read(session, settings)


@router.get("/status", response_model=ResponseStatusRead, summary="Get automated-response status")
def response_status(
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> ResponseStatusRead:
    return response_engine.get_status(session, settings, client)


@router.get("/config", response_model=ResponseConfigRead, summary="Get response-mode configuration")
def response_config(
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> ResponseConfigRead:
    return _config_read(session, settings)


@router.patch("/config", response_model=ResponseConfigRead, summary="Set the response mode")
def update_response_config(
    payload: ResponseConfigUpdate,
    request: Request,
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> ResponseConfigRead:
    set_mode(session, mode=payload.mode.value, actor=user, ip_address=safe_client_ip(request))
    config = _config_read(session, settings)
    session.commit()
    return config


@router.post("/enable-auto-block", response_model=ResponseConfigRead, summary="Enable AUTO_BLOCK mode")
def enable_auto_block(
    request: Request,
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> ResponseConfigRead:
    set_mode(
        session, mode=ResponseMode.AUTO_BLOCK.value, actor=user, ip_address=safe_client_ip(request)
    )
    config = _config_read(session, settings)
    session.commit()
    return config


@router.post("/disable-auto-block", response_model=ResponseConfigRead, summary="Disable AUTO_BLOCK (return to DRY_RUN)")
def disable_auto_block(
    request: Request,
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> ResponseConfigRead:
    set_mode(
        session, mode=ResponseMode.DRY_RUN.value, actor=user, ip_address=safe_client_ip(request)
    )
    config = _config_read(session, settings)
    session.commit()
    return config


@router.get("/actions", response_model=ResponseActionListResponse, summary="List response actions")
def list_response_actions(
    action_type: str | None = Query(default=None, max_length=32),
    execution_status: str | None = Query(default=None, max_length=32),
    incident_id: uuid.UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> ResponseActionListResponse:
    return response_engine.list_actions(
        session, action_type=action_type, execution_status=execution_status,
        incident_id=incident_id, page=page, page_size=page_size,
    )


@router.get("/actions/{action_id}", response_model=ResponseActionRead, summary="Get a response action")
def get_response_action(
    action_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> ResponseActionRead:
    return response_engine.get_action(session, action_id)


@router.get(
    "/actions/{action_id}/audit",
    response_model=TimelineResponse,
    summary="Get the audit timeline for a response action",
)
def get_response_action_audit(
    action_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> TimelineResponse:
    return response_engine.get_action_audit(
        session, action_id, page=page, page_size=page_size
    )


@router.post(
    "/manual-block",
    response_model=FirewallBlockResult,
    summary="Manually block an IP (gated, dry-run aware, whitelist enforced)",
)
def manual_block(
    payload: FirewallBlockRequest,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    if whitelist_service.match_ip(session, str(payload.ip)).matched:
        raise BusinessRuleError("The address is whitelisted; manual block was refused.")
    result = firewall_service.block_ip(
        session,
        client,  # type: ignore[arg-type]
        actor=user,
        ip=str(payload.ip),
        reason=payload.reason,
        incident_id=payload.incident_id,
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result


@router.post(
    "/manual-unblock",
    response_model=FirewallBlockResult,
    summary="Manually unblock an IP (gated, dry-run aware)",
)
def manual_unblock(
    payload: FirewallUnblockRequest,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    result = firewall_service.unblock_ip(
        session,
        client,  # type: ignore[arg-type]
        actor=user,
        ip=str(payload.ip),
        reason=payload.reason,
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result


@router.post(
    "/actions/{action_id}/approve",
    response_model=PolicyDecisionRead,
    summary="Approve a pending response decision",
)
def approve_response_action(
    action_id: uuid.UUID,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> PolicyDecisionRead:
    row = response_engine.approve_decision(
        session, action_id, actor=user, settings=settings,
        firewall_client=client, ip_address=safe_client_ip(request),
    )
    decision = to_decision_read(session, row)
    session.commit()
    return decision


@router.post(
    "/actions/{action_id}/reject",
    response_model=PolicyDecisionRead,
    summary="Reject a pending response decision",
)
def reject_response_action(
    action_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> PolicyDecisionRead:
    row = response_engine.reject_decision(
        session, action_id, actor=user, ip_address=safe_client_ip(request)
    )
    decision = to_decision_read(session, row)
    session.commit()
    return decision


@router.get("/expiring-blocks", response_model=ExpiringBlocksResponse, summary="List blocks expiring soon")
def expiring_blocks(
    within_seconds: int = Query(default=3600, ge=0, le=604800),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.FIREWALL_READ)),
) -> ExpiringBlocksResponse:
    rows = response_engine.list_expiring_blocks(session, within_seconds=within_seconds)
    return ExpiringBlocksResponse(
        items=[
            ExpiringBlockRead(
                blocked_ip_id=row.id,
                ip=str(row.ip_address),
                reason=row.reason,
                incident_id=row.incident_id,
                blocked_at=row.blocked_at,
                expires_at=row.expires_at,  # type: ignore[arg-type]
            )
            for row in rows
        ],
        total=len(rows),
    )


@router.post(
    "/actions/{action_id}/retry-unblock",
    response_model=FirewallBlockResult,
    summary="Retry unblocking an expired block",
)
def retry_unblock(
    request: Request,
    action_id: uuid.UUID,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
) -> FirewallBlockResult:
    source_action = session.get(ResponseAction, action_id)
    if source_action is None:
        raise NotFoundError("Response action not found.")
    if source_action.target_ip is None:
        raise BusinessRuleError("The source action has no target IP to unblock.")
    target_ip = str(source_action.target_ip)
    result = firewall_service.unblock_ip(
        session,
        client,  # type: ignore[arg-type]
        actor=user,
        ip=target_ip,
        reason="Manual retry of expired temporary block unblock",
        client_ip=safe_client_ip(request),
        settings=settings,
    )
    session.commit()
    return result
