"""Phase 7 policy-management and evaluation routes.

Reads/evaluations require `policies:read`; creating, updating, enabling,
disabling, soft-deleting policies and approving decisions require
`policies:manage` (Administrator). Evaluation records decisions only —
nothing is ever executed against the firewall in this phase.
"""

from __future__ import annotations

import math
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.enums import DecisionType, PolicyActionType
from app.models.user import User
from app.schemas.incident import TimelineResponse
from app.schemas.policy import (
    EvaluationListResponse,
    PolicyCreateRequest,
    PolicyDecisionRead,
    PolicyEvaluateRequest,
    PolicyListResponse,
    PolicyRead,
    PolicyStatusRequest,
    PolicyUpdateRequest,
)
from app.api.routes.firewall import get_firewall_client
from app.core.config import Settings, get_settings
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.services import policy_service
from app.services.response_engine import engine as response_engine
from app.services.audit_service import safe_client_ip
from app.services.policy_engine.evaluator import (
    EvaluationFilters,
    evaluate_by_ref,
    list_evaluations,
    to_decision_read,
)
from app.models.response_action import ResponseAction
from app.core.exceptions import NotFoundError

router = APIRouter(prefix="/policies", tags=["policies"])


@router.get("", response_model=PolicyListResponse, summary="List policies")
def list_policies(
    search: str | None = Query(default=None, max_length=128),
    is_enabled: bool | None = Query(default=None),
    action_type: PolicyActionType | None = Query(default=None),
    policy_category: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    sort_by: Literal["created_at", "updated_at", "name", "priority"] = Query(default="priority"),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> PolicyListResponse:
    return policy_service.list_policies(
        session,
        policy_service.PolicyFilters(
            search=search,
            is_enabled=is_enabled,
            action_type=action_type.value if action_type else None,
            policy_category=policy_category,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_order=sort_order,
        ),
    )


@router.post("/evaluate", response_model=PolicyDecisionRead, summary="Evaluate policies for a stored alert")
def evaluate_policy(
    payload: PolicyEvaluateRequest,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> PolicyDecisionRead:
    row = evaluate_by_ref(
        session,
        alert_ref=payload.alert_id,
        incident_id=payload.incident_id,
        actor=user,
        trigger="api",
    )
    # Phase 9: apply the configured response mode (dry-run by default).
    row = response_engine.apply_decision(
        session, row, settings=settings, actor=user, firewall_client=client
    )
    decision = to_decision_read(session, row)
    session.commit()
    return decision


@router.get("/evaluations", response_model=EvaluationListResponse, summary="List policy evaluations")
def list_evaluations_route(
    alert_id: uuid.UUID | None = Query(default=None),
    incident_id: uuid.UUID | None = Query(default=None),
    policy_id: uuid.UUID | None = Query(default=None),
    decision_type: DecisionType | None = Query(default=None),
    execution_status: str | None = Query(default=None, max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> EvaluationListResponse:
    rows, total = list_evaluations(
        session,
        EvaluationFilters(
            alert_id=alert_id,
            incident_id=incident_id,
            policy_id=policy_id,
            decision_type=decision_type.value if decision_type else None,
            execution_status=execution_status,
            page=page,
            page_size=page_size,
        ),
    )
    return EvaluationListResponse(
        items=[to_decision_read(session, row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) if total else 0,
    )


@router.get("/evaluations/{evaluation_id}", response_model=PolicyDecisionRead, summary="Get a policy evaluation")
def get_evaluation(
    evaluation_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> PolicyDecisionRead:
    row = session.get(ResponseAction, evaluation_id)
    if row is None or row.action_type != "policy_evaluation":
        raise NotFoundError("Policy evaluation not found.")
    return to_decision_read(session, row)


@router.patch("/decisions/{decision_id}/approve", response_model=PolicyDecisionRead, summary="Approve a pending policy decision")
def approve_decision(
    decision_id: uuid.UUID,
    request: Request,
    client: UbuntuFirewallClient = Depends(get_firewall_client),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyDecisionRead:
    # Phase 9: approval may execute when every gate allows it; otherwise the
    # decision remains approved-but-unexecuted.
    row = response_engine.approve_decision(
        session, decision_id, actor=user, settings=settings,
        firewall_client=client, ip_address=safe_client_ip(request),
    )
    decision = to_decision_read(session, row)
    session.commit()
    return decision


@router.patch("/decisions/{decision_id}/reject", response_model=PolicyDecisionRead, summary="Reject a pending policy decision")
def reject_decision(
    decision_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyDecisionRead:
    row = response_engine.reject_decision(
        session, decision_id, actor=user, ip_address=safe_client_ip(request)
    )
    decision = to_decision_read(session, row)
    session.commit()
    return decision


@router.get("/{policy_id}", response_model=PolicyRead, summary="Get policy details")
def policy_detail(
    policy_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> PolicyRead:
    return policy_service.to_read(policy_service.get_policy_or_404(session, policy_id))


@router.post("", response_model=PolicyRead, summary="Create a policy", status_code=201)
def create_policy(
    payload: PolicyCreateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyRead:
    policy = policy_service.create_policy(
        session, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return policy


@router.put("/{policy_id}", response_model=PolicyRead, summary="Update a policy")
def update_policy(
    policy_id: uuid.UUID,
    payload: PolicyUpdateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyRead:
    policy = policy_service.get_policy_or_404(session, policy_id)
    updated = policy_service.update_policy(
        session, policy, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return updated


@router.patch("/{policy_id}/status", response_model=PolicyRead, summary="Enable or disable a policy")
def set_policy_status(
    policy_id: uuid.UUID,
    payload: PolicyStatusRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyRead:
    policy = policy_service.get_policy_or_404(session, policy_id)
    updated = policy_service.set_policy_enabled(
        session, policy, actor=user, is_enabled=payload.is_enabled, ip_address=safe_client_ip(request)
    )
    session.commit()
    return updated


@router.delete("/{policy_id}", response_model=PolicyRead, summary="Soft-delete a policy (disable)")
def delete_policy(
    policy_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
) -> PolicyRead:
    policy = policy_service.get_policy_or_404(session, policy_id)
    updated = policy_service.soft_delete_policy(
        session, policy, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return updated


@router.get("/{policy_id}/history", response_model=TimelineResponse, summary="Get policy change history")
def policy_history(
    policy_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.POLICIES_READ)),
) -> TimelineResponse:
    policy = policy_service.get_policy_or_404(session, policy_id)
    return policy_service.policy_history(session, policy, page=page, page_size=page_size)
