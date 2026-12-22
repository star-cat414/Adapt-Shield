"""Automated response orchestration on top of Phase 7 decisions.

Safety hierarchy (fail closed at every layer):
mode (dry_run < approval_required < auto_block) → policy `requires_approval`
always wins over AUTO_BLOCK → protected-IP recheck → Phase 8 env gates →
firewall_service (its own protected/duplicate/verify checks) → helper's own
dry-run/allowlist gates. Any failure records a failed action and executes
nothing further.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.integrations.ubuntu_firewall.exceptions import FirewallError
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.blocked_ip import BlockedIP
from app.models.enums import ResponseMode
from app.models.incident import Incident
from app.models.policy import Policy
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.incident import TimelineEvent, TimelineResponse
from app.schemas.response import (
    ExpiringBlockRead,
    ResponseActionListResponse,
    ResponseActionRead,
    ResponseConfigRead,
    ResponseStatusRead,
    ResponseVirusTotalRead,
    ResponseWhitelistRead,
)
from app.core.permissions import Permission
from app.services import firewall_service, notification_service
from app.services.audit_service import record_audit
from app.services.policy_engine.conditions import protected_reason
from app.services.response_engine.config_store import (
    ResponseConfig,
    execution_gate,
    get_config,
    set_mode,
)

__all__ = [
    "ResponseConfig",
    "apply_decision",
    "approve_decision",
    "config_to_read",
    "expire_blocks",
    "get_action",
    "get_action_audit",
    "get_config",
    "get_status",
    "list_actions",
    "list_expiring_blocks",
    "reject_decision",
    "set_mode",
]

_INTENT_BY_DECISION = {
    "recommend_block": "block_ip",
    "recommend_unblock": "unblock_ip",
    "require_approval": None,  # resolved from evaluation_details
}


def _now() -> datetime:
    return datetime.now(UTC)


def _details(row: ResponseAction) -> dict[str, Any]:
    return dict(row.evaluation_details) if isinstance(row.evaluation_details, dict) else {}


def _intended_action(row: ResponseAction) -> str | None:
    details = _details(row)
    intended = details.get("intended_action")
    if isinstance(intended, str) and intended in {"block_ip", "unblock_ip"}:
        return intended
    return _INTENT_BY_DECISION.get(row.decision_type or "")


def config_to_read(session: Session, settings: Settings) -> ResponseConfigRead:
    config = get_config(session)
    allowed, gate_reason = execution_gate(settings, config)
    return ResponseConfigRead(
        mode=config.mode,
        auto_block_enabled=config.auto_block_enabled,
        dry_run=settings.ubuntu_firewall_dry_run,
        firewall_enabled=settings.ubuntu_firewall_enabled,
        execution_allowed=allowed and config.mode == ResponseMode.AUTO_BLOCK.value,
        execution_block_reason=gate_reason,
        updated_by_id=config.updated_by_id,
        updated_at=config.updated_at,
    )


def _audit(
    session: Session,
    *,
    action: str,
    row: ResponseAction,
    actor: User | None,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="response_action",
        resource_id=str(row.id),
        user_id=actor.id if actor else None,
        ip_address=ip_address,
        details=details,
    )


def _block_duration(policy: Policy | None, settings: Settings) -> int | None:
    if policy is not None and policy.block_duration_seconds is not None:
        duration = int(policy.block_duration_seconds)
    else:
        duration = int(settings.response_default_block_seconds)
    return duration or None


def _execute_intent(
    session: Session,
    row: ResponseAction,
    *,
    intent: str,
    actor: User | None,
    settings: Settings,
    firewall_client: UbuntuFirewallClient | None,
    ip_address: str | None,
) -> ResponseAction:
    client = firewall_client or UbuntuFirewallClient.from_settings(settings)
    details = _details(row)
    policy = session.get(Policy, row.policy_id) if row.policy_id else None
    target_ip = str(row.target_ip) if row.target_ip is not None else ""
    reason_text = f"Automated response for policy decision {row.id}: {(row.reason or '')[:250]}"

    expires_at: datetime | None = None
    if intent == "block_ip":
        duration = _block_duration(policy, settings)
        expires_at = _now() + timedelta(seconds=duration) if duration else None

    row.execution_status = "executing"
    row.evaluation_details = details
    session.flush()
    try:
        if intent == "block_ip":
            result = firewall_service.block_ip(
                session,
                client,  # type: ignore[arg-type]
                actor=actor,
                ip=target_ip,
                reason=reason_text,
                incident_id=row.incident_id,
                expires_at=expires_at,
                settings=settings,
            )
        else:
            result = firewall_service.unblock_ip(
                session,
                client,  # type: ignore[arg-type]
                actor=actor,
                ip=target_ip,
                reason=reason_text,
                settings=settings,
            )
    except FirewallError as exc:
        row.execution_status = "failed"
        row.error_message = f"{exc.category.value}: {exc.message}"[:500]
        row.completed_at = _now()
        details["execution_error_category"] = exc.category.value
        row.evaluation_details = details
        _audit(
            session, action="response.execution_failed", row=row, actor=actor,
            ip_address=ip_address,
            details={"target_ip": target_ip, "category": exc.category.value},
        )
        session.flush()
        notification_service.notify_response_event(
            session, row, kind="failed", actor=actor, settings=settings
        )
        return row
    except BusinessRuleError as exc:
        row.execution_status = "failed"
        row.error_message = f"business_rule: {exc.message}"[:500]
        row.completed_at = _now()
        details["execution_error_category"] = "business_rule"
        row.evaluation_details = details
        _audit(
            session, action="response.execution_failed", row=row, actor=actor,
            ip_address=ip_address,
            details={"target_ip": target_ip, "category": "business_rule"},
        )
        session.flush()
        notification_service.notify_response_event(
            session, row, kind="failed", actor=actor, settings=settings
        )
        return row

    details["executed_action_id"] = str(result.action_id) if result.action_id else None
    row.evaluation_details = details
    if result.executed:
        row.execution_status = "succeeded"
        row.executed_at = _now()
        row.completed_at = _now()
        row.expires_at = expires_at if intent == "block_ip" else None
        row.result = (row.result or result.message or "")[:1000]
    elif result.status == "already_blocked":
        row.execution_status = "succeeded"
        row.completed_at = _now()
        blocked = session.scalar(
            select(BlockedIP).where(
                BlockedIP.ip_address == target_ip, BlockedIP.status == "active"
            )
        )
        row.expires_at = blocked.expires_at if blocked else expires_at
    else:
        row.execution_status = "skipped"
        row.result = result.message
    _audit(
        session, action="response.executed", row=row, actor=actor,
        ip_address=ip_address,
        details={"target_ip": target_ip, "intent": intent, "executed_action_id": details["executed_action_id"]},
    )
    session.flush()
    if row.execution_status == "succeeded":
        notification_service.notify_response_event(
            session, row, kind="executed", actor=actor, settings=settings
        )
    return row


def apply_decision(
    session: Session,
    row: ResponseAction,
    *,
    settings: Settings | None = None,
    actor: User | None = None,
    firewall_client: UbuntuFirewallClient | None = None,
    ip_address: str | None = None,
) -> ResponseAction:
    """Apply the configured response mode to a Phase 7 decision row."""

    settings = settings or get_settings()
    if row.action_type != "policy_evaluation":
        return row
    if row.execution_status in {"succeeded", "failed", "rejected", "skipped"}:
        return row

    config = get_config(session)
    details = _details(row)
    details["response_mode"] = config.mode
    row.evaluation_details = details

    intent = _intended_action(row)
    if row.decision_type not in _INTENT_BY_DECISION or intent not in {"block_ip", "unblock_ip"}:
        session.flush()
        return row

    target_ip = str(row.target_ip) if row.target_ip is not None else None
    if intent == "block_ip":
        safety_reason = protected_reason(row.target_ip, settings)
        if safety_reason is not None:
            details["execution_suppressed"] = safety_reason
            row.evaluation_details = details
            session.flush()
            return row

    if config.mode == ResponseMode.DRY_RUN.value:
        details["simulated"] = True
        details["execution_suppressed"] = "dry_run_mode"
        row.evaluation_details = details
        session.flush()
        return row

    policy = session.get(Policy, row.policy_id) if row.policy_id else None
    policy_requires_approval = bool(policy.requires_approval) if policy else (
        row.decision_type == "require_approval"
    )

    if config.mode == ResponseMode.APPROVAL_REQUIRED.value or policy_requires_approval:
        row.decision_type = "require_approval"
        row.execution_status = "pending_approval"
        row.evaluation_details = details
        session.flush()
        notification_service.notify_response_event(
            session, row, kind="approval_required", actor=actor, settings=settings
        )
        return row

    # AUTO_BLOCK with no policy-level approval requirement.
    allowed, gate_reason = execution_gate(settings, config)
    if not allowed:
        details["execution_suppressed"] = gate_reason
        row.evaluation_details = details
        session.flush()
        return row
    return _execute_intent(
        session, row, intent=intent, actor=actor, settings=settings,
        firewall_client=firewall_client, ip_address=ip_address,
    )


def approve_decision(
    session: Session,
    decision_id: uuid.UUID,
    *,
    actor: User,
    settings: Settings | None = None,
    firewall_client: UbuntuFirewallClient | None = None,
    ip_address: str | None = None,
) -> ResponseAction:
    settings = settings or get_settings()
    row = session.get(ResponseAction, decision_id)
    if row is None or row.action_type != "policy_evaluation":
        raise NotFoundError("Response decision not found.")
    if row.execution_status != "pending_approval":
        raise BusinessRuleError("Only decisions pending approval can be approved.")

    row.approved_by_id = actor.id
    row.approved_at = _now()
    row.execution_status = "approved"
    session.flush()
    _audit(
        session, action="response.approved", row=row, actor=actor,
        ip_address=ip_address, details={"decision_type": row.decision_type},
    )
    session.flush()
    notification_service.notify_response_event(
        session, row, kind="approved", actor=actor, settings=settings
    )

    intent = _intended_action(row)
    config = get_config(session)
    allowed, gate_reason = execution_gate(settings, config)
    details = _details(row)
    details["response_mode"] = config.mode
    if intent not in {"block_ip", "unblock_ip"}:
        row.evaluation_details = details
        session.flush()
        return row
    if not allowed:
        details["execution_suppressed"] = gate_reason
        row.evaluation_details = details
        session.flush()
        return row
    return _execute_intent(
        session, row, intent=intent, actor=actor, settings=settings,
        firewall_client=firewall_client, ip_address=ip_address,
    )


def reject_decision(
    session: Session,
    decision_id: uuid.UUID,
    *,
    actor: User,
    ip_address: str | None = None,
) -> ResponseAction:
    row = session.get(ResponseAction, decision_id)
    if row is None or row.action_type != "policy_evaluation":
        raise NotFoundError("Response decision not found.")
    if row.execution_status != "pending_approval":
        raise BusinessRuleError("Only decisions pending approval can be rejected.")
    row.execution_status = "rejected"
    row.result = "Rejected by an authorized reviewer. No action was taken."
    session.flush()
    _audit(
        session, action="response.rejected", row=row, actor=actor,
        ip_address=ip_address, details={"decision_type": row.decision_type},
    )
    session.flush()
    notification_service.notify_response_event(
        session, row, kind="rejected", actor=actor, settings=None
    )
    return row


def expire_blocks(
    session: Session,
    client: UbuntuFirewallClient,
    *,
    settings: Settings | None = None,
    actor: User | None = None,
    limit: int = 50,
) -> dict[str, int]:
    """Unblock expired project-managed blocks; failures stay active for retry."""

    settings = settings or get_settings()
    result = {"processed": 0, "succeeded": 0, "failed": 0, "skipped_backoff": 0}
    if not settings.ubuntu_firewall_enabled or settings.ubuntu_firewall_dry_run:
        return result

    now = _now()
    candidates = session.scalars(
        select(BlockedIP)
        .where(BlockedIP.status == "active", BlockedIP.expires_at.is_not(None), BlockedIP.expires_at <= now)
        .order_by(BlockedIP.expires_at.asc())
        .limit(limit)
    ).all()

    for record in candidates:
        recent_failure = session.scalar(
            select(ResponseAction.id).where(
                ResponseAction.action_type == "unblock_ip",
                ResponseAction.target_ip == record.ip_address,
                ResponseAction.execution_status == "failed",
                ResponseAction.created_at >= now - timedelta(seconds=300),
            ).limit(1)
        )
        if recent_failure is not None:
            result["skipped_backoff"] += 1
            continue
        result["processed"] += 1
        try:
            outcome = firewall_service.unblock_ip(
                session,
                client,  # type: ignore[arg-type]
                actor=actor,
                ip=str(record.ip_address),
                reason="Automatic expiration of temporary block",
                settings=settings,
            )
        except FirewallError:
            result["failed"] += 1
            continue
        except BusinessRuleError:
            result["failed"] += 1
            continue
        if outcome.executed:
            result["succeeded"] += 1
            notification_service.notify_safely(
                session,
                settings=settings,
                event_type="response.block_expired",
                category="response",
                severity="medium",
                title=f"Temporary firewall block expired for {record.ip_address}",
                description="A project-managed temporary block expired and was removed.",
                dedupe_key=f"blocked-ip:{record.id}:expired",
                related_entity_type="blocked_ip",
                related_entity_id=str(record.id),
                permission=Permission.FIREWALL_READ,
                exclude_user_ids=[actor.id] if actor is not None else [],
            )
        else:
            result["failed"] += 1
    session.flush()
    return result


def list_expiring_blocks(
    session: Session, *, within_seconds: int = 3600, limit: int = 100
) -> list[BlockedIP]:
    now = _now()
    return list(
        session.scalars(
            select(BlockedIP)
            .where(
                BlockedIP.status == "active",
                BlockedIP.expires_at.is_not(None),
                BlockedIP.expires_at <= now + timedelta(seconds=within_seconds),
            )
            .order_by(BlockedIP.expires_at.asc())
            .limit(limit)
        ).all()
    )


def to_action_read(session: Session, row: ResponseAction) -> ResponseActionRead:
    details = _details(row)
    alert = session.get(Alert, row.alert_id) if row.alert_id is not None else None
    incident = (
        session.get(Incident, row.incident_id) if row.incident_id is not None else None
    )
    raw_vt = details.get("virustotal")
    virustotal = (
        ResponseVirusTotalRead(**raw_vt) if isinstance(raw_vt, dict) else None
    )
    raw_wl = details.get("whitelist")
    whitelist = (
        ResponseWhitelistRead(**raw_wl) if isinstance(raw_wl, dict) else None
    )
    severity: str | None = None
    if alert is not None:
        severity = notification_service.severity_for_alert_level(int(alert.rule_level))
    elif incident is not None:
        severity = incident.severity
    return ResponseActionRead(
        id=row.id,
        incident_id=row.incident_id,
        incident_number=incident.incident_number if incident is not None else None,
        policy_id=row.policy_id,
        alert_id=row.alert_id,
        action_type=row.action_type,
        target_ip=str(row.target_ip) if row.target_ip is not None else None,
        execution_status=row.execution_status,
        execution_mode=row.execution_mode,
        decision_type=row.decision_type,
        reason=row.reason,
        result=row.result,
        error_message=row.error_message,
        requested_by=row.requested_by,
        approved_by_id=row.approved_by_id,
        approved_at=row.approved_at,
        expires_at=row.expires_at,
        executed_at=row.executed_at,
        completed_at=row.completed_at,
        created_at=row.created_at,
        detection_source=(
            alert.source_type
            if alert is not None and alert.source_type
            else (incident.detection_source if incident is not None else None)
        ),
        rule_id=alert.rule_id if alert is not None else None,
        severity=severity,
        virustotal=virustotal,
        whitelist=whitelist,
        telegram_status=notification_service.telegram_status_for_response(
            session, row.id
        ),
    )


def list_actions(
    session: Session,
    *,
    action_type: str | None = None,
    execution_status: str | None = None,
    incident_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 20,
) -> ResponseActionListResponse:
    conditions = []
    if action_type:
        conditions.append(ResponseAction.action_type == action_type)
    if execution_status:
        conditions.append(ResponseAction.execution_status == execution_status)
    if incident_id is not None:
        conditions.append(ResponseAction.incident_id == incident_id)
    total = session.scalar(select(func.count()).select_from(ResponseAction).where(*conditions)) or 0
    rows = session.scalars(
        select(ResponseAction)
        .where(*conditions)
        .order_by(ResponseAction.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return ResponseActionListResponse(
        items=[to_action_read(session, row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )


def get_action(session: Session, action_id: uuid.UUID) -> ResponseActionRead:
    row = session.get(ResponseAction, action_id)
    if row is None:
        raise NotFoundError("Response action not found.")
    return to_action_read(session, row)


def get_action_audit(
    session: Session,
    action_id: uuid.UUID,
    *,
    page: int = 1,
    page_size: int = 50,
) -> TimelineResponse:
    """Return the audit timeline for a response action (and its evaluation)."""

    row = session.get(ResponseAction, action_id)
    if row is None:
        raise NotFoundError("Response action not found.")
    conditions = [AuditLog.resource_id == str(action_id)]
    total = (
        session.scalar(select(func.count()).select_from(AuditLog).where(*conditions)) or 0
    )
    rows = session.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    user_ids = {entry.user_id for entry in rows if entry.user_id is not None}
    usernames: dict[uuid.UUID, str] = {}
    if user_ids:
        usernames = {
            user.id: user.username
            for user in session.scalars(select(User).where(User.id.in_(user_ids))).all()
        }
    return TimelineResponse(
        items=[
            TimelineEvent(
                id=entry.id,
                action=entry.action,
                actor_user_id=entry.user_id,
                actor_username=usernames.get(entry.user_id) if entry.user_id else None,
                details=entry.details if isinstance(entry.details, dict) else None,
                created_at=entry.created_at,
            )
            for entry in rows
        ],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )


def get_status(
    session: Session,
    settings: Settings | None = None,
    firewall_client: UbuntuFirewallClient | None = None,
) -> ResponseStatusRead:
    settings = settings or get_settings()
    config = config_to_read(session, settings)
    pending = session.scalar(
        select(func.count()).select_from(ResponseAction).where(
            ResponseAction.execution_status == "pending_approval"
        )
    ) or 0
    active_blocks = session.scalar(
        select(func.count()).select_from(BlockedIP).where(BlockedIP.status == "active")
    ) or 0
    expiring_soon = len(list_expiring_blocks(session, within_seconds=3600, limit=1000))
    last_success = session.scalar(
        select(func.max(ResponseAction.executed_at)).where(
            ResponseAction.execution_status == "succeeded",
            ResponseAction.action_type.in_(["block_ip", "unblock_ip"]),
        )
    )
    reachable: bool | None = None
    ufw_active: bool | None = None
    helper_dry: bool | None = None
    if firewall_client is not None and settings.ubuntu_firewall_enabled and settings.ubuntu_ssh_configured:
        health = firewall_service.get_health(firewall_client, settings)  # type: ignore[arg-type]
        reachable = health.reachable
        ufw_active = health.ufw_active
        helper_dry = health.helper_dry_run
    return ResponseStatusRead(
        mode=config.mode,
        auto_block_enabled=config.auto_block_enabled,
        dry_run=settings.ubuntu_firewall_dry_run,
        firewall_enabled=settings.ubuntu_firewall_enabled,
        execution_allowed=config.execution_allowed,
        execution_block_reason=config.execution_block_reason,
        updated_by_id=config.updated_by_id,
        updated_at=config.updated_at,
        pending_approvals=int(pending),
        active_blocks=int(active_blocks),
        expiring_soon=int(expiring_soon),
        last_successful_action_at=last_success,
        firewall_reachable=reachable,
        ufw_active=ufw_active,
        helper_dry_run=helper_dry,
        checked_at=_now(),
    )
