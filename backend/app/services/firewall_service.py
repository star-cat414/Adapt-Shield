"""Firewall operation orchestration (Phase 8).

Order of safety checks for every mutation: integration enabled + configured
→ strict IP validation (schema/`ipaddress`) → protected-IP refusal →
duplicate/idempotency handling → dry-run short-circuit → helper execution →
post-operation verification. Success is only reported after verification.
Failures and denials are recorded (ResponseAction + audit) before raising.
"""

from __future__ import annotations

import math
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.integrations.ubuntu_firewall.exceptions import (
    FirewallError,
    FirewallErrorCategory,
    disabled,
    not_configured,
)
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.firewall import (
    BlockedIPListResponse,
    BlockedIPReadOut,
    FirewallActionListResponse,
    FirewallActionRead,
    FirewallBlockResult,
    FirewallHealthRead,
    FirewallRulesRead,
    FirewallStatusRead,
    UfwRuleRead,
)
from app.services.alert_ingestion.validator import validate_ip
from app.services.audit_service import record_audit, record_audit_safely
from app.services.policy_engine.conditions import protected_reason


def _ensure_enabled(settings: Settings) -> None:
    if not settings.ubuntu_firewall_enabled:
        raise disabled()
    if not settings.ubuntu_ssh_configured:
        raise not_configured()


def _now() -> datetime:
    return datetime.now(UTC)


def _audit_denied(
    session: Session,
    *,
    actor: User | None,
    action: str,
    ip: str,
    category: str,
    ip_address: str | None,
) -> None:
    record_audit_safely(
        session,
        action=action,
        resource_type="firewall",
        resource_id=ip[:128],
        user_id=actor.id if actor else None,
        ip_address=ip_address,
        details={"target_ip": ip, "category": category},
    )


def _new_action(
    session: Session,
    *,
    actor: User | None,
    action_type: str,
    ip: str,
    incident_id: uuid.UUID | None,
    dry_run: bool,
) -> ResponseAction:
    row = ResponseAction(
        incident_id=incident_id,
        action_type=action_type,
        target_ip=ip,
        execution_status="pending",
        execution_mode="dry_run" if dry_run else "manual",
        requested_by=actor.id if actor else None,
    )
    session.add(row)
    session.flush()
    return row


def _audit(
    session: Session,
    *,
    action: str,
    actor: User | None,
    resource_id: str,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="firewall",
        resource_id=resource_id,
        user_id=actor.id if actor else None,
        ip_address=ip_address,
        details=details,
    )


def get_health(client: UbuntuFirewallClient, settings: Settings | None = None) -> FirewallHealthRead:
    settings = settings or get_settings()
    checked_at = _now()
    if not settings.ubuntu_firewall_enabled:
        return FirewallHealthRead(
            configured=settings.ubuntu_ssh_configured,
            enabled=False,
            reachable=False,
            dry_run=settings.ubuntu_firewall_dry_run,
            error_category=FirewallErrorCategory.DISABLED.value,
            detail="Ubuntu firewall integration is disabled.",
            checked_at=checked_at,
        )
    if not settings.ubuntu_ssh_configured:
        return FirewallHealthRead(
            configured=False,
            enabled=True,
            reachable=False,
            dry_run=settings.ubuntu_firewall_dry_run,
            error_category=FirewallErrorCategory.NOT_CONFIGURED.value,
            detail="Ubuntu SSH connection is not configured.",
            checked_at=checked_at,
        )
    try:
        result, _rules, active = client.status()
    except FirewallError as exc:
        return FirewallHealthRead(
            configured=True,
            enabled=True,
            reachable=False,
            dry_run=settings.ubuntu_firewall_dry_run,
            error_category=exc.category.value,
            detail=exc.message,
            checked_at=checked_at,
        )
    return FirewallHealthRead(
        configured=True,
        enabled=True,
        reachable=True,
        dry_run=settings.ubuntu_firewall_dry_run,
        helper_dry_run=result.dry_run,
        ufw_active=active,
        detail="Ubuntu firewall helper reachable.",
        checked_at=checked_at,
    )


def get_status(client: UbuntuFirewallClient, settings: Settings | None = None) -> FirewallStatusRead:
    settings = settings or get_settings()
    _ensure_enabled(settings)
    result, rules, active = client.status()
    return FirewallStatusRead(
        active=active,
        rules=[
            UfwRuleRead(
                number=rule.number,
                to_text=rule.to_text,
                action=rule.action,
                from_text=rule.from_text,
                comment=rule.comment,
            )
            for rule in rules
        ],
        total=len(rules),
        helper_dry_run=result.dry_run,
        checked_at=_now(),
    )


def get_rules(client: UbuntuFirewallClient, settings: Settings | None = None) -> FirewallRulesRead:
    status = get_status(client, settings)
    return FirewallRulesRead(rules=status.rules, total=status.total, checked_at=status.checked_at)


def _validate_target(
    session: Session,
    *,
    actor: User,
    ip: str,
    dry_run: bool,
    action_label: str,
    ip_address: str | None,
    settings: Settings,
) -> str:
    canonical = validate_ip(ip)
    if canonical is None:
        _audit_denied(
            session, actor=actor, action=f"firewall.{action_label}_denied",
            ip=ip[:128], category="invalid_ip", ip_address=ip_address,
        )
        raise BusinessRuleError("Target must be a valid IPv4 or IPv6 address.")
    reason = protected_reason(canonical, settings)
    if reason is not None:
        _audit_denied(
            session, actor=actor, action=f"firewall.{action_label}_denied",
            ip=canonical, category="protected_ip", ip_address=ip_address,
        )
        raise BusinessRuleError(f"Refusing to operate on a protected target: {reason}.")
    return canonical


def block_ip(
    session: Session,
    client: UbuntuFirewallClient,
    *,
    actor: User | None,
    ip: str,
    reason: str,
    incident_id: uuid.UUID | None = None,
    expires_at: datetime | None = None,
    client_ip: str | None = None,
    settings: Settings | None = None,
) -> FirewallBlockResult:
    settings = settings or get_settings()
    _ensure_enabled(settings)
    canonical = _validate_target(
        session, actor=actor, ip=ip, dry_run=settings.ubuntu_firewall_dry_run,
        action_label="block", ip_address=client_ip, settings=settings,
    )
    if incident_id is not None and session.get(Incident, incident_id) is None:
        raise NotFoundError("Incident not found.")

    existing = session.scalar(
        select(BlockedIP).where(
            BlockedIP.ip_address == canonical, BlockedIP.status == "active"
        )
    )
    if existing is not None:
        row = _new_action(
            session, actor=actor, action_type="block_ip", ip=canonical,
            incident_id=incident_id, dry_run=settings.ubuntu_firewall_dry_run,
        )
        row.execution_status = "succeeded"
        row.result = "IP already has an active block record (idempotent)."
        row.completed_at = _now()
        _audit(
            session, action="firewall.block_duplicate", actor=actor,
            resource_id=str(row.id), ip_address=client_ip,
            details={"target_ip": canonical, "blocked_ip_id": str(existing.id)},
        )
        session.flush()
        return FirewallBlockResult(
            action_id=row.id, blocked_ip_id=existing.id, ip=canonical,
            dry_run=settings.ubuntu_firewall_dry_run, executed=False, verified=True,
            status="already_blocked", message="IP already has an active block record.",
        )

    row = _new_action(
        session, actor=actor, action_type="block_ip", ip=canonical,
        incident_id=incident_id, dry_run=settings.ubuntu_firewall_dry_run,
    )

    if settings.ubuntu_firewall_dry_run:
        row.execution_status = "skipped"
        row.result = "DRY_RUN: no firewall change was applied."
        _audit(
            session, action="firewall.block_dry_run", actor=actor,
            resource_id=str(row.id), ip_address=client_ip,
            details={"target_ip": canonical, "action_id": str(row.id)},
        )
        session.flush()
        return FirewallBlockResult(
            action_id=row.id, blocked_ip_id=None, ip=canonical, dry_run=True,
            executed=False, verified=False, status="simulated",
            message="DRY_RUN enabled: block validated but no firewall change was applied.",
        )

    try:
        helper_result = client.block(canonical)
        verified = client.verify_blocked(canonical)
        if not verified:
            raise FirewallError(
                "Firewall state verification failed after block.",
                category=FirewallErrorCategory.VERIFICATION_FAILED,
            )
    except FirewallError as exc:
        row.execution_status = "failed"
        row.error_message = f"{exc.category.value}: {exc.message}"[:500]
        row.completed_at = _now()
        _audit(
            session, action="firewall.block_failed", actor=actor,
            resource_id=str(row.id), ip_address=client_ip,
            details={"target_ip": canonical, "action_id": str(row.id), "category": exc.category.value},
        )
        session.commit()
        raise

    now = _now()
    try:
        with session.begin_nested():
            blocked = BlockedIP(
                ip_address=canonical,
                reason=reason,
                source="manual",
                status="active",
                incident_id=incident_id,
                blocked_at=now,
                expires_at=expires_at,
            )
            session.add(blocked)
            session.flush()
    except IntegrityError:
        blocked = session.scalar(
            select(BlockedIP).where(
                BlockedIP.ip_address == canonical, BlockedIP.status == "active"
            )
        )
        if blocked is None:
            raise

    row.execution_status = "succeeded"
    row.result = helper_result.message
    row.executed_at = now
    row.completed_at = now
    row.expires_at = expires_at
    _audit(
        session, action="firewall.block_succeeded", actor=actor,
        resource_id=str(row.id), ip_address=client_ip,
        details={"target_ip": canonical, "action_id": str(row.id), "blocked_ip_id": str(blocked.id), "verified": True},
    )
    session.flush()
    return FirewallBlockResult(
        action_id=row.id, blocked_ip_id=blocked.id, ip=canonical, dry_run=False,
        executed=True, verified=True, status="blocked",
        message="IP blocked and verified in firewall state.",
    )


def unblock_ip(
    session: Session,
    client: UbuntuFirewallClient,
    *,
    actor: User | None,
    ip: str,
    reason: str,
    client_ip: str | None = None,
    settings: Settings | None = None,
) -> FirewallBlockResult:
    settings = settings or get_settings()
    _ensure_enabled(settings)
    canonical = _validate_target(
        session, actor=actor, ip=ip, dry_run=settings.ubuntu_firewall_dry_run,
        action_label="unblock", ip_address=client_ip, settings=settings,
    )

    active_record = session.scalar(
        select(BlockedIP).where(
            BlockedIP.ip_address == canonical, BlockedIP.status == "active"
        )
    )
    row = _new_action(
        session, actor=actor, action_type="unblock_ip", ip=canonical,
        incident_id=active_record.incident_id if active_record else None,
        dry_run=settings.ubuntu_firewall_dry_run,
    )

    if settings.ubuntu_firewall_dry_run:
        row.execution_status = "skipped"
        row.result = "DRY_RUN: no firewall change was applied."
        _audit(
            session, action="firewall.unblock_dry_run", actor=actor,
            resource_id=str(row.id), ip_address=client_ip,
            details={"target_ip": canonical, "action_id": str(row.id)},
        )
        session.flush()
        return FirewallBlockResult(
            action_id=row.id,
            blocked_ip_id=active_record.id if active_record else None,
            ip=canonical, dry_run=True, executed=False, verified=False,
            status="simulated",
            message="DRY_RUN enabled: unblock validated but no firewall change was applied.",
        )

    try:
        helper_result = client.unblock(canonical)
        verified = client.verify_unblocked(canonical)
        if not verified:
            raise FirewallError(
                "Firewall state verification failed after unblock.",
                category=FirewallErrorCategory.VERIFICATION_FAILED,
            )
    except FirewallError as exc:
        row.execution_status = "failed"
        row.error_message = f"{exc.category.value}: {exc.message}"[:500]
        row.completed_at = _now()
        _audit(
            session, action="firewall.unblock_failed", actor=actor,
            resource_id=str(row.id), ip_address=client_ip,
            details={"target_ip": canonical, "action_id": str(row.id), "category": exc.category.value},
        )
        session.commit()
        raise

    now = _now()
    if active_record is not None:
        active_record.status = "unblocked"
        active_record.unblocked_at = now
    row.execution_status = "succeeded"
    row.result = helper_result.message
    row.executed_at = now
    row.completed_at = now
    _audit(
        session, action="firewall.unblock_succeeded", actor=actor,
        resource_id=str(row.id), ip_address=client_ip,
        details={
            "target_ip": canonical,
            "action_id": str(row.id),
            "blocked_ip_id": str(active_record.id) if active_record else None,
            "verified": True,
            "already_unblocked": active_record is None,
        },
    )
    session.flush()
    return FirewallBlockResult(
        action_id=row.id,
        blocked_ip_id=active_record.id if active_record else None,
        ip=canonical, dry_run=False, executed=True, verified=True,
        status="unblocked" if active_record else "already_unblocked",
        message="IP unblock verified in firewall state." if active_record else "No active block record existed; helper confirmed no project rule (idempotent).",
    )


def _blocked_read(record: BlockedIP) -> BlockedIPReadOut:
    return BlockedIPReadOut(
        id=record.id,
        ip_address=str(record.ip_address),
        reason=record.reason,
        source=record.source,
        status=record.status,
        incident_id=record.incident_id,
        blocked_at=record.blocked_at,
        expires_at=record.expires_at,
        unblocked_at=record.unblocked_at,
        created_at=record.created_at,
    )


def list_blocked_ips(
    session: Session,
    *,
    status: str | None = None,
    ip: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> BlockedIPListResponse:
    conditions = []
    if status:
        conditions.append(BlockedIP.status == status)
    if ip:
        canonical = validate_ip(ip)
        if canonical is None:
            raise BusinessRuleError("The 'ip' filter is not a valid IP address.")
        conditions.append(BlockedIP.ip_address == canonical)
    total = session.scalar(select(func.count()).select_from(BlockedIP).where(*conditions)) or 0
    rows = session.scalars(
        select(BlockedIP)
        .where(*conditions)
        .order_by(BlockedIP.blocked_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return BlockedIPListResponse(
        items=[_blocked_read(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )


def _action_read(row: ResponseAction) -> FirewallActionRead:
    return FirewallActionRead(
        id=row.id,
        incident_id=row.incident_id,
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
        executed_at=row.executed_at,
        completed_at=row.completed_at,
        created_at=row.created_at,
    )


def list_actions(
    session: Session,
    *,
    action_type: str | None = None,
    execution_status: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> FirewallActionListResponse:
    conditions = [ResponseAction.action_type.in_(["block_ip", "unblock_ip"])]
    if action_type:
        conditions.append(ResponseAction.action_type == action_type)
    if execution_status:
        conditions.append(ResponseAction.execution_status == execution_status)
    total = session.scalar(select(func.count()).select_from(ResponseAction).where(*conditions)) or 0
    rows = session.scalars(
        select(ResponseAction)
        .where(*conditions)
        .order_by(ResponseAction.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    response = FirewallActionListResponse(
        items=[_action_read(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )
    return response


def get_action(session: Session, action_id: uuid.UUID) -> FirewallActionRead:
    row = session.get(ResponseAction, action_id)
    if row is None or row.action_type not in {"block_ip", "unblock_ip"}:
        raise NotFoundError("Firewall action not found.")
    return _action_read(row)
