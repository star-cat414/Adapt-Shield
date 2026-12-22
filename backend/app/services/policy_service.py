"""Policy CRUD, soft-disable, history and decision approval (Phase 7).

Management mutations require `policies:manage` (enforced by route
dependencies). Every change bumps `version`, records an audit event, and is
therefore visible through the policy history endpoint (audit-backed).
Deletion is soft: the policy is disabled, never hard-deleted, preserving
policy and decision history.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.exceptions import BusinessRuleError, ConflictError, NotFoundError
from app.models.audit_log import AuditLog
from app.models.policy import Policy
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.incident import TimelineEvent, TimelineResponse
from app.schemas.policy import (
    PolicyCreateRequest,
    PolicyListResponse,
    PolicyRead,
    PolicyUpdateRequest,
)
from app.services.audit_service import record_audit
from app.services.policy_engine.conditions import canonical_ip_list
from app.services.policy_engine.evaluator import to_decision_read
from app.schemas.policy import PolicyDecisionRead


@dataclass(frozen=True)
class PolicyFilters:
    search: str | None = None
    is_enabled: bool | None = None
    action_type: str | None = None
    policy_category: str | None = None
    page: int = 1
    page_size: int = 20
    sort_by: Literal["created_at", "updated_at", "name", "priority"] = "priority"
    sort_order: Literal["asc", "desc"] = "desc"


def to_read(policy: Policy) -> PolicyRead:
    return PolicyRead(
        id=policy.id,
        name=policy.name,
        description=policy.description,
        severity_threshold=policy.severity_threshold,
        max_alert_count=policy.max_alert_count,
        time_window_seconds=policy.time_window_seconds,
        action_type=policy.action_type,
        is_enabled=policy.is_enabled,
        requires_approval=policy.requires_approval,
        priority=policy.priority,
        policy_category=policy.policy_category,
        conditions=policy.conditions if isinstance(policy.conditions, dict) else None,
        excluded_source_ips=list(policy.excluded_source_ips)
        if isinstance(policy.excluded_source_ips, list)
        else [],
        excluded_destination_ips=list(policy.excluded_destination_ips)
        if isinstance(policy.excluded_destination_ips, list)
        else [],
        cooldown_seconds=policy.cooldown_seconds,
        block_duration_seconds=policy.block_duration_seconds,
        version=policy.version,
        last_triggered_at=policy.last_triggered_at,
        created_by=policy.created_by,
        created_at=policy.created_at,
        updated_at=policy.updated_at,
    )


def get_policy_or_404(session: Session, policy_id: uuid.UUID) -> Policy:
    policy = session.get(Policy, policy_id)
    if policy is None:
        raise NotFoundError("Policy not found.")
    return policy


def _audit(
    session: Session,
    *,
    action: str,
    actor: User,
    policy: Policy,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="policy",
        resource_id=str(policy.id),
        user_id=actor.id,
        ip_address=ip_address,
        details=details,
    )


def _conditions_payload(payload: Any) -> dict[str, Any] | None:
    if payload.conditions is None:
        return None
    return payload.conditions.model_dump(exclude_none=True)


def create_policy(
    session: Session,
    *,
    actor: User,
    payload: PolicyCreateRequest,
    ip_address: str | None,
) -> PolicyRead:
    name = payload.name.strip()
    if not name:
        raise BusinessRuleError("Policy name must not be empty.")
    existing = session.scalar(select(Policy).where(Policy.name == name))
    if existing is not None:
        raise ConflictError("A policy with this name already exists.")

    policy = Policy(
        name=name,
        description=payload.description.strip() if payload.description else None,
        severity_threshold=payload.severity_threshold,
        max_alert_count=payload.max_alert_count,
        time_window_seconds=payload.time_window_seconds,
        action_type=payload.action_type.value,
        is_enabled=payload.is_enabled,
        requires_approval=payload.requires_approval,
        priority=payload.priority,
        policy_category=payload.policy_category.strip().lower() if payload.policy_category else None,
        conditions=_conditions_payload(payload),
        excluded_source_ips=canonical_ip_list(payload.excluded_source_ips, label="excluded_source_ips") or None,
        excluded_destination_ips=canonical_ip_list(
            payload.excluded_destination_ips, label="excluded_destination_ips"
        )
        or None,
        cooldown_seconds=payload.cooldown_seconds,
        block_duration_seconds=payload.block_duration_seconds,
        version=1,
        created_by=actor.id,
    )
    session.add(policy)
    session.flush()
    _audit(
        session,
        action="policy.created",
        actor=actor,
        policy=policy,
        ip_address=ip_address,
        details={"name": policy.name, "action_type": policy.action_type, "is_enabled": policy.is_enabled, "version": 1},
    )
    session.flush()
    return to_read(policy)


def _sort_column(sort_by: str) -> Any:
    return {
        "created_at": Policy.created_at,
        "updated_at": Policy.updated_at,
        "name": Policy.name,
        "priority": Policy.priority,
    }[sort_by]


def list_policies(session: Session, filters: PolicyFilters) -> PolicyListResponse:
    conditions = []
    if filters.search:
        term = filters.search.strip()
        conditions.append(Policy.name.ilike(f"%{term}%"))
    if filters.is_enabled is not None:
        conditions.append(Policy.is_enabled.is_(filters.is_enabled))
    if filters.action_type:
        conditions.append(Policy.action_type == filters.action_type)
    if filters.policy_category:
        conditions.append(Policy.policy_category == filters.policy_category.strip().lower())

    total = session.scalar(select(func.count()).select_from(Policy).where(*conditions)) or 0
    column = _sort_column(filters.sort_by)
    ordering = column.asc() if filters.sort_order == "asc" else column.desc()
    rows = session.scalars(
        select(Policy)
        .where(*conditions)
        .order_by(ordering, Policy.created_at.asc())
        .offset((filters.page - 1) * filters.page_size)
        .limit(filters.page_size)
    ).all()
    return PolicyListResponse(
        items=[to_read(policy) for policy in rows],
        total=int(total),
        page=filters.page,
        page_size=filters.page_size,
        pages=math.ceil(int(total) / filters.page_size) if total else 0,
    )


def update_policy(
    session: Session,
    policy: Policy,
    *,
    actor: User,
    payload: PolicyUpdateRequest,
    ip_address: str | None,
) -> PolicyRead:
    supplied = payload.model_fields_set
    changed: list[str] = []

    simple_fields = (
        "description",
        "severity_threshold",
        "max_alert_count",
        "time_window_seconds",
        "is_enabled",
        "requires_approval",
        "priority",
        "cooldown_seconds",
        "block_duration_seconds",
    )
    for field_name in simple_fields:
        if field_name in supplied:
            setattr(policy, field_name, getattr(payload, field_name))
            changed.append(field_name)
    if "name" in supplied:
        if payload.name is None or not payload.name.strip():
            raise BusinessRuleError("Policy name must not be empty.")
        new_name = payload.name.strip()
        duplicate = session.scalar(
            select(Policy).where(Policy.name == new_name, Policy.id != policy.id)
        )
        if duplicate is not None:
            raise ConflictError("A policy with this name already exists.")
        policy.name = new_name
        changed.append("name")
    if "action_type" in supplied:
        if payload.action_type is None:
            raise BusinessRuleError("Policy action_type cannot be null.")
        policy.action_type = payload.action_type.value
        changed.append("action_type")
    if "policy_category" in supplied:
        policy.policy_category = (
            payload.policy_category.strip().lower() if payload.policy_category else None
        )
        changed.append("policy_category")
    if "conditions" in supplied:
        policy.conditions = _conditions_payload(payload)
        changed.append("conditions")
    if "excluded_source_ips" in supplied:
        policy.excluded_source_ips = (
            canonical_ip_list(payload.excluded_source_ips or [], label="excluded_source_ips") or None
        )
        changed.append("excluded_source_ips")
    if "excluded_destination_ips" in supplied:
        policy.excluded_destination_ips = (
            canonical_ip_list(
                payload.excluded_destination_ips or [], label="excluded_destination_ips"
            )
            or None
        )
        changed.append("excluded_destination_ips")

    if changed:
        policy.version = int(policy.version or 1) + 1
    session.flush()
    if changed:
        _audit(
            session,
            action="policy.updated",
            actor=actor,
            policy=policy,
            ip_address=ip_address,
            details={"changed_fields": sorted(changed), "version": policy.version},
        )
        session.flush()
    return to_read(policy)


def set_policy_enabled(
    session: Session,
    policy: Policy,
    *,
    actor: User,
    is_enabled: bool,
    ip_address: str | None,
) -> PolicyRead:
    if policy.is_enabled == is_enabled:
        return to_read(policy)
    policy.is_enabled = is_enabled
    policy.version = int(policy.version or 1) + 1
    session.flush()
    _audit(
        session,
        action="policy.enabled" if is_enabled else "policy.disabled",
        actor=actor,
        policy=policy,
        ip_address=ip_address,
        details={"is_enabled": is_enabled, "version": policy.version},
    )
    session.flush()
    return to_read(policy)


def soft_delete_policy(
    session: Session,
    policy: Policy,
    *,
    actor: User,
    ip_address: str | None,
) -> PolicyRead:
    """Soft deletion: disable the policy; history/rows are preserved."""

    if policy.is_enabled:
        policy.is_enabled = False
        policy.version = int(policy.version or 1) + 1
    session.flush()
    _audit(
        session,
        action="policy.deleted",
        actor=actor,
        policy=policy,
        ip_address=ip_address,
        details={"soft_delete": True, "is_enabled": policy.is_enabled, "version": policy.version},
    )
    session.flush()
    return to_read(policy)


def policy_history(
    session: Session, policy: Policy, *, page: int = 1, page_size: int = 50
) -> TimelineResponse:
    base_conditions = [
        AuditLog.resource_type == "policy",
        AuditLog.resource_id == str(policy.id),
    ]
    total = (
        session.scalar(select(func.count()).select_from(AuditLog).where(*base_conditions)) or 0
    )
    rows = session.scalars(
        select(AuditLog)
        .where(*base_conditions)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    user_ids = {row.user_id for row in rows if row.user_id is not None}
    usernames: dict[uuid.UUID, str] = {}
    if user_ids:
        usernames = {
            user.id: user.username
            for user in session.scalars(select(User).where(User.id.in_(user_ids))).all()
        }
    return TimelineResponse(
        items=[
            TimelineEvent(
                id=row.id,
                action=row.action,
                actor_user_id=row.user_id,
                actor_username=usernames.get(row.user_id) if row.user_id else None,
                details=row.details if isinstance(row.details, dict) else None,
                created_at=row.created_at,
            )
            for row in rows
        ],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )


def approve_decision(
    session: Session,
    decision_id: uuid.UUID,
    *,
    actor: User,
    ip_address: str | None,
) -> PolicyDecisionRead:
    row = session.get(ResponseAction, decision_id)
    if row is None or row.action_type != "policy_evaluation":
        raise NotFoundError("Policy decision not found.")
    if row.execution_status != "pending_approval":
        raise BusinessRuleError("Only decisions pending approval can be approved.")
    row.execution_status = "approved"
    row.result = "Approved by an administrator for later-phase execution. Not executed in Phase 7."
    session.flush()
    _audit_decision(session, row, action="policy.decision_approved", actor=actor, ip_address=ip_address)
    session.flush()
    return to_decision_read(session, row)


def reject_decision(
    session: Session,
    decision_id: uuid.UUID,
    *,
    actor: User,
    ip_address: str | None,
) -> PolicyDecisionRead:
    row = session.get(ResponseAction, decision_id)
    if row is None or row.action_type != "policy_evaluation":
        raise NotFoundError("Policy decision not found.")
    if row.execution_status != "pending_approval":
        raise BusinessRuleError("Only decisions pending approval can be rejected.")
    row.execution_status = "rejected"
    row.result = "Rejected by an administrator. No action will be taken."
    session.flush()
    _audit_decision(session, row, action="policy.decision_rejected", actor=actor, ip_address=ip_address)
    session.flush()
    return to_decision_read(session, row)


def _audit_decision(
    session: Session,
    row: ResponseAction,
    *,
    action: str,
    actor: User,
    ip_address: str | None,
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="policy",
        resource_id=str(row.policy_id) if row.policy_id else str(row.id),
        user_id=actor.id,
        ip_address=ip_address,
        details={
            "decision_id": str(row.id),
            "decision_type": row.decision_type,
            "execution_status": row.execution_status,
        },
    )
