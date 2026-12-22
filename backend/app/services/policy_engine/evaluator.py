"""Deterministic policy evaluation engine.

Conflict strategy (documented, deterministic):

1. Enabled policies are evaluated in priority order (higher first; ties by
   ``created_at`` then ``id``).
2. Exclusions (per-policy excluded IP/CIDR lists) suppress a policy before
   matching. A global IP-safety check suppresses block recommendations for
   protected/invalid/missing source IPs — safety always beats approval.
3. Matching policies are grouped by the highest priority present. If that
   group contains conflicting intended actions, the decision is NO_ACTION
   with an explicit conflict explanation (never a silently chosen action).
4. Otherwise the single winning policy (earliest created in the top group)
   determines the outcome; block/unblock intents become recommendations, or
   REQUIRE_APPROVAL when the policy requires approval. Nothing is executed:
   rows are stored with ``execution_mode='dry_run'``.

Idempotency: a SHA-256 dedupe key over (alert, incident, enabled-policy
id:version set) makes repeat evaluations of the same event return the
existing decision row instead of creating duplicates.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import NotFoundError
from app.models.alert import Alert
from app.models.enums import DecisionType, ResponseActionType
from app.models.incident import Incident
from app.models.policy import Policy
from app.models.response_action import ResponseAction
from app.schemas.policy import PolicyDecisionRead
from app.services import virustotal_service, whitelist_service
from app.services.audit_service import record_audit
from app.services.policy_engine.conditions import (
    effective_conditions,
    ip_matches_entries,
    protected_reason,
)
from app.services.policy_engine.decision import PolicyDecision
from app.services.policy_engine.exceptions import InvalidPolicyConditions
from app.services.policy_engine.matcher import match_policy


@dataclass(frozen=True)
class EvaluationFilters:
    alert_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    policy_id: uuid.UUID | None = None
    decision_type: str | None = None
    execution_status: str | None = None
    page: int = 1
    page_size: int = 20


def _enabled_policies(session: Session) -> list[Policy]:
    return list(
        session.scalars(
            select(Policy)
            .where(Policy.is_enabled.is_(True))
            .order_by(Policy.priority.desc(), Policy.created_at.asc(), Policy.id.asc())
        ).all()
    )


def _count_matching_alerts(session: Session, alert: Alert, window_seconds: int) -> int:
    start = alert.alert_timestamp - timedelta(seconds=window_seconds)
    conditions = [
        Alert.alert_timestamp >= start,
        Alert.alert_timestamp <= alert.alert_timestamp,
        Alert.rule_id == alert.rule_id,
    ]
    if alert.source_ip is not None:
        conditions.append(Alert.source_ip == str(alert.source_ip))
    return int(session.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0)


def _dedupe_key(alert: Alert, incident: Incident | None, policies: list[Policy]) -> str:
    fingerprint = ";".join(f"{policy.id}:{policy.version}" for policy in policies)
    material = f"{alert.id}|{incident.id if incident else ''}|{fingerprint}"
    return "policy-eval:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def _decide(
    *,
    winner: Policy | None,
    alert: Alert,
    settings: Settings,
    conflict: dict[str, Any] | None,
    evaluation: dict[str, Any],
) -> PolicyDecision:
    if conflict is not None:
        return PolicyDecision(
            decision_type=DecisionType.NO_ACTION,
            reason=(
                "Conflicting policies at the highest matching priority require "
                "manual review; no action was selected."
            ),
            intended_action=None,
            evaluation=evaluation,
        )
    if winner is None:
        return PolicyDecision(
            decision_type=DecisionType.NO_ACTION,
            reason="No enabled policy matched this alert.",
            evaluation=evaluation,
        )

    intent = winner.action_type
    source_ip = str(alert.source_ip) if alert.source_ip is not None else None

    if intent == "block_ip":
        safety_reason = protected_reason(alert.source_ip, settings)
        if safety_reason is not None:
            return PolicyDecision(
                decision_type=DecisionType.IGNORE,
                reason=f"Block recommendation suppressed: {safety_reason}.",
                matched_policy_id=winner.id,
                matched_policy_name=winner.name,
                intended_action=intent,
                evaluation=evaluation,
            )
        if winner.requires_approval:
            return PolicyDecision(
                decision_type=DecisionType.REQUIRE_APPROVAL,
                reason=f"Policy '{winner.name}' matched and requires approval before any block could be considered.",
                matched_policy_id=winner.id,
                matched_policy_name=winner.name,
                intended_action=intent,
                approval_required=True,
                execution_status="pending_approval",
                evaluation=evaluation,
            )
        return PolicyDecision(
            decision_type=DecisionType.RECOMMEND_BLOCK,
            reason=f"Policy '{winner.name}' matched; blocking {source_ip} is recommended (not executed in Phase 7).",
            matched_policy_id=winner.id,
            matched_policy_name=winner.name,
            intended_action=intent,
            evaluation=evaluation,
        )

    if intent == "unblock_ip":
        if source_ip is None:
            return PolicyDecision(
                decision_type=DecisionType.IGNORE,
                reason="Unblock recommendation suppressed: alert has no source IP.",
                matched_policy_id=winner.id,
                matched_policy_name=winner.name,
                intended_action=intent,
                evaluation=evaluation,
            )
        if winner.requires_approval:
            return PolicyDecision(
                decision_type=DecisionType.REQUIRE_APPROVAL,
                reason=f"Policy '{winner.name}' matched and requires approval before any unblock could be considered.",
                matched_policy_id=winner.id,
                matched_policy_name=winner.name,
                intended_action=intent,
                approval_required=True,
                execution_status="pending_approval",
                evaluation=evaluation,
            )
        return PolicyDecision(
            decision_type=DecisionType.RECOMMEND_UNBLOCK,
            reason=f"Policy '{winner.name}' matched; unblocking {source_ip} is recommended (not executed in Phase 7).",
            matched_policy_id=winner.id,
            matched_policy_name=winner.name,
            intended_action=intent,
            evaluation=evaluation,
        )

    if intent == "log_only":
        return PolicyDecision(
            decision_type=DecisionType.LOG_ONLY,
            reason=f"Policy '{winner.name}' matched; log-only decision recorded.",
            matched_policy_id=winner.id,
            matched_policy_name=winner.name,
            intended_action=intent,
            evaluation=evaluation,
        )
    if intent == "ignore":
        return PolicyDecision(
            decision_type=DecisionType.IGNORE,
            reason=f"Policy '{winner.name}' matched; alert is to be ignored.",
            matched_policy_id=winner.id,
            matched_policy_name=winner.name,
            intended_action=intent,
            evaluation=evaluation,
        )
    # create_incident: recommendation only in Phase 7 (no incident is created).
    return PolicyDecision(
        decision_type=DecisionType.CREATE_INCIDENT,
        reason=f"Policy '{winner.name}' matched; incident creation is recommended (not auto-created in Phase 7).",
        matched_policy_id=winner.id,
        matched_policy_name=winner.name,
        intended_action=intent,
        evaluation=evaluation,
    )


def evaluate_alert(
    session: Session,
    alert: Alert,
    *,
    incident: Incident | None = None,
    actor: Any | None = None,
    settings: Settings | None = None,
    trigger: Literal["api", "automatic", "manual"] = "api",
) -> ResponseAction:
    """Evaluate enabled policies for a trusted stored alert and record the decision."""

    settings = settings or get_settings()
    policies = _enabled_policies(session)
    dedupe_key = _dedupe_key(alert, incident, policies)

    existing = session.scalar(
        select(ResponseAction).where(ResponseAction.dedupe_key == dedupe_key)
    )
    if existing is not None:
        return existing

    evaluated_at = datetime.now(UTC)
    evaluations: list[dict[str, Any]] = []
    matches: list[Policy] = []
    threshold_counts: dict[str, int] = {}

    for policy in policies:
        entry: dict[str, Any] = {
            "policy_id": str(policy.id),
            "policy_name": policy.name,
            "priority": policy.priority,
            "policy_version": policy.version,
            "action_type": policy.action_type,
            "matched": False,
        }
        evaluations.append(entry)

        if ip_matches_entries(alert.source_ip, policy.excluded_source_ips):
            entry["reason"] = "excluded_source_ip"
            continue
        if ip_matches_entries(alert.destination_ip, policy.excluded_destination_ips):
            entry["reason"] = "excluded_destination_ip"
            continue

        try:
            conditions = effective_conditions(policy)
        except InvalidPolicyConditions:
            entry["reason"] = "invalid_stored_conditions"
            continue

        threshold_count: int | None = None
        if conditions.threshold.count is not None and conditions.threshold.window_seconds:
            threshold_count = _count_matching_alerts(
                session, alert, int(conditions.threshold.window_seconds)
            )
            threshold_counts[str(policy.id)] = threshold_count

        result = match_policy(conditions, alert, incident, threshold_count=threshold_count)
        entry["checks"] = [check.to_dict() for check in result.checks]
        if not result.matched:
            entry["reason"] = "conditions_not_met"
            continue

        if (
            policy.cooldown_seconds
            and policy.last_triggered_at is not None
            and evaluated_at - policy.last_triggered_at < timedelta(seconds=policy.cooldown_seconds)
        ):
            entry["reason"] = "cooldown_active"
            continue

        entry["matched"] = True
        matches.append(policy)

    winner: Policy | None = None
    conflict: dict[str, Any] | None = None
    if matches:
        top_priority = max(policy.priority for policy in matches)
        top_group = [policy for policy in matches if policy.priority == top_priority]
        top_actions = {policy.action_type for policy in top_group}
        if len(top_actions) > 1:
            conflict = {
                "priority": top_priority,
                "policies": [
                    {
                        "policy_id": str(policy.id),
                        "policy_name": policy.name,
                        "action_type": policy.action_type,
                    }
                    for policy in top_group
                ],
            }
        else:
            winner = top_group[0]

    evaluation: dict[str, Any] = {
        "trigger": trigger,
        "evaluations": evaluations,
        "threshold_counts": threshold_counts,
        "conflict": conflict,
        "protected_check": {
            "target_ip": str(alert.source_ip) if alert.source_ip is not None else None,
            "reason": protected_reason(alert.source_ip, settings),
        },
    }

    decision = _decide(
        winner=winner,
        alert=alert,
        settings=settings,
        conflict=conflict,
        evaluation=evaluation,
    )

    # Phase 16 enrichment: whitelist suppression runs before VirusTotal, and
    # neither can ever authorize an action. A whitelist match forces IGNORE;
    # a VirusTotal verdict only annotates the decision and, at/above the
    # threshold, marks it eligible for human review. Errors/unknowns never
    # become malicious and never trigger a response.
    whitelist_match = whitelist_service.match_ip(session, alert.source_ip)
    evaluation["whitelist"] = whitelist_match.to_dict()
    if whitelist_match.matched:
        evaluation["virustotal"] = {
            "reputation": virustotal_service.REPUTATION_UNKNOWN,
            "source": "skipped_whitelist",
            "eligible_for_review": False,
            "manual_review": False,
            "malicious_count": 0,
            "threshold": int(settings.virustotal_malicious_threshold),
        }
        decision = PolicyDecision(
            decision_type=DecisionType.IGNORE,
            reason=(
                f"Alert source {alert.source_ip} is whitelisted "
                f"({whitelist_match.reason}); no response action is permitted."
            ),
            matched_policy_id=decision.matched_policy_id,
            matched_policy_name=decision.matched_policy_name,
            intended_action=None,
            evaluation=evaluation,
        )
    else:
        if winner is None:
            # No policy matched (or policies conflicted): there is no response
            # candidate, so an external reputation lookup is unnecessary and
            # would only waste quota/rate limit.
            evaluation["virustotal"] = {
                "reputation": virustotal_service.REPUTATION_UNKNOWN,
                "source": "skipped_no_policy",
                "eligible_for_review": False,
                "manual_review": False,
                "malicious_count": 0,
                "threshold": int(settings.virustotal_malicious_threshold),
            }
            evaluation["virustotal_recommendation"] = "skipped_no_policy"
        else:
            reputation = virustotal_service.evaluate_ip(
                session, alert.source_ip, settings=settings
            )
            evaluation["virustotal"] = reputation.to_dict()
            if reputation.reputation == virustotal_service.REPUTATION_MALICIOUS:
                evaluation["virustotal_recommendation"] = "eligible_for_review"
            elif reputation.manual_review:
                evaluation["virustotal_recommendation"] = "manual_review"
            else:
                evaluation["virustotal_recommendation"] = "low_risk"

    decision.evaluation_timestamp = evaluated_at
    decision.evaluation["intended_action"] = decision.intended_action

    row = ResponseAction(
        incident_id=incident.id if incident else None,
        action_type=ResponseActionType.POLICY_EVALUATION.value,
        target_ip=str(alert.source_ip) if alert.source_ip is not None else None,
        execution_status=decision.execution_status,
        execution_mode="dry_run",
        requested_by=actor.id if actor is not None else None,
        result=decision.reason,
        policy_id=decision.matched_policy_id,
        alert_id=alert.id,
        decision_type=decision.decision_type.value,
        reason=decision.reason,
        evaluation_details=decision.evaluation,
        dedupe_key=dedupe_key,
    )
    session.add(row)
    if (
        winner is not None
        and conflict is None
        and decision.decision_type != DecisionType.IGNORE
    ):
        winner.last_triggered_at = evaluated_at
    session.flush()

    record_audit(
        session,
        action="policy.evaluated",
        resource_type="policy_evaluation",
        resource_id=str(row.id),
        user_id=actor.id if actor is not None else None,
        details={
            "decision_type": row.decision_type,
            "matched_policy_id": str(row.policy_id) if row.policy_id else None,
            "alert_id": str(alert.id),
            "incident_id": str(incident.id) if incident else None,
            "trigger": trigger,
        },
    )
    session.flush()
    return row


def resolve_alert(session: Session, alert_ref: str) -> Alert:
    alert: Alert | None = None
    try:
        alert = session.get(Alert, uuid.UUID(alert_ref))
    except (ValueError, AttributeError, TypeError):
        alert = None
    if alert is None:
        alert = session.scalar(select(Alert).where(Alert.wazuh_alert_id == alert_ref))
    if alert is None:
        raise NotFoundError("Alert not found.")
    return alert


def evaluate_by_ref(
    session: Session,
    *,
    alert_ref: str,
    incident_id: uuid.UUID | None = None,
    actor: Any | None = None,
    settings: Settings | None = None,
    trigger: Literal["api", "automatic", "manual"] = "api",
) -> ResponseAction:
    alert = resolve_alert(session, alert_ref)
    incident: Incident | None = None
    if incident_id is not None:
        incident = session.get(Incident, incident_id)
        if incident is None:
            raise NotFoundError("Incident not found.")
    return evaluate_alert(session, alert, incident=incident, actor=actor, settings=settings, trigger=trigger)


def to_decision_read(session: Session, row: ResponseAction) -> PolicyDecisionRead:
    policy_name: str | None = None
    policy_version: int | None = None
    if row.policy_id is not None:
        policy = session.get(Policy, row.policy_id)
        if policy is not None:
            policy_name = policy.name
            policy_version = policy.version
    wazuh_alert_id: str | None = None
    if row.alert_id is not None:
        alert = session.get(Alert, row.alert_id)
        if alert is not None:
            wazuh_alert_id = alert.wazuh_alert_id

    details = row.evaluation_details if isinstance(row.evaluation_details, dict) else {}
    intended_action = details.get("intended_action") if isinstance(details.get("intended_action"), str) else None
    if intended_action is None:
        # Derive from the winning policy entry when present.
        for entry in details.get("evaluations", []) if isinstance(details.get("evaluations"), list) else []:
            if isinstance(entry, dict) and entry.get("matched") and entry.get("policy_id") == (
                str(row.policy_id) if row.policy_id else None
            ):
                intended_action = entry.get("action_type")
                break

    return PolicyDecisionRead(
        decision_id=row.id,
        matched_policy_id=row.policy_id,
        matched_policy_name=policy_name,
        policy_version=policy_version,
        alert_id=row.alert_id,
        wazuh_alert_id=wazuh_alert_id,
        incident_id=row.incident_id,
        target_ip=str(row.target_ip) if row.target_ip is not None else None,
        decision_type=row.decision_type or "no_action",
        intended_action=intended_action,
        reason=row.reason or row.result or "",
        approval_required=row.execution_status == "pending_approval",
        execution_status=row.execution_status,
        execution_mode=row.execution_mode,
        evaluation_timestamp=row.created_at,
        executed_at=row.executed_at,
        result=row.result,
        explanation=details,
    )


def list_evaluations(session: Session, filters: EvaluationFilters) -> tuple[list[ResponseAction], int]:
    conditions = [ResponseAction.action_type == ResponseActionType.POLICY_EVALUATION.value]
    if filters.alert_id is not None:
        conditions.append(ResponseAction.alert_id == filters.alert_id)
    if filters.incident_id is not None:
        conditions.append(ResponseAction.incident_id == filters.incident_id)
    if filters.policy_id is not None:
        conditions.append(ResponseAction.policy_id == filters.policy_id)
    if filters.decision_type is not None:
        conditions.append(ResponseAction.decision_type == filters.decision_type)
    if filters.execution_status is not None:
        conditions.append(ResponseAction.execution_status == filters.execution_status)

    total = session.scalar(select(func.count()).select_from(ResponseAction).where(*conditions)) or 0
    rows = session.scalars(
        select(ResponseAction)
        .where(*conditions)
        .order_by(ResponseAction.created_at.desc())
        .offset((filters.page - 1) * filters.page_size)
        .limit(filters.page_size)
    ).all()
    return list(rows), int(total)
