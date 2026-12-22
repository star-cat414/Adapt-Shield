"""Declarative condition matching.

Semantics: **AND** — every condition that is present in the policy must pass
for the policy to match. Absent conditions are skipped. An alert that is
missing a field required by a present condition fails that condition with an
explanatory detail (never an exception), so malformed/partial alerts from
Phase 5 cannot crash evaluation.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from app.models.alert import Alert
from app.models.incident import Incident
from app.services.policy_engine.conditions import ip_matches_entries, parse_ip
from app.services.policy_engine.schemas import PolicyConditions

_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class CheckResult:
    condition: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"condition": self.condition, "passed": self.passed, "detail": self.detail}


@dataclass
class MatchResult:
    matched: bool
    checks: list[CheckResult] = field(default_factory=list)


def _ip_condition_detail(
    label: str, actual: Any, *, ip: str | None, cidrs: list[str]
) -> CheckResult:
    wanted = [entry for entry in ([ip] if ip else []) + list(cidrs)]
    if actual is None or str(actual).strip() == "":
        return CheckResult(label, False, f"alert has no {label} value")
    if parse_ip(actual) is None:
        return CheckResult(label, False, f"alert {label} value is invalid")
    if ip_matches_entries(actual, wanted):
        return CheckResult(label, True, f"{label} {actual} matches {', '.join(wanted)}")
    return CheckResult(label, False, f"{label} {actual} does not match {', '.join(wanted)}")


def match_policy(
    conditions: PolicyConditions,
    alert: Alert,
    incident: Incident | None,
    *,
    threshold_count: int | None,
) -> MatchResult:
    checks: list[CheckResult] = []

    rule = conditions.rule
    if rule.min_level is not None or rule.max_level is not None:
        passed = True
        if rule.min_level is not None and alert.rule_level < rule.min_level:
            passed = False
        if rule.max_level is not None and alert.rule_level > rule.max_level:
            passed = False
        detail = f"rule level {alert.rule_level}"
        if rule.min_level is not None:
            detail += f" (minimum {rule.min_level})"
        if rule.max_level is not None:
            detail += f" (maximum {rule.max_level})"
        checks.append(CheckResult("rule_level", passed, detail))
    if rule.ids:
        checks.append(
            CheckResult(
                "rule_ids",
                alert.rule_id in rule.ids,
                f"rule id {alert.rule_id} {'is' if alert.rule_id in rule.ids else 'is not'} in policy rule list",
            )
        )

    if conditions.source.ip or conditions.source.cidrs:
        checks.append(
            _ip_condition_detail(
                "source_ip", alert.source_ip, ip=conditions.source.ip, cidrs=conditions.source.cidrs
            )
        )
    if conditions.destination.ip or conditions.destination.cidrs:
        checks.append(
            _ip_condition_detail(
                "destination_ip",
                alert.destination_ip,
                ip=conditions.destination.ip,
                cidrs=conditions.destination.cidrs,
            )
        )

    if conditions.protocol:
        actual = (alert.protocol or "").lower() or None
        if actual is None:
            checks.append(CheckResult("protocol", False, "alert has no protocol value"))
        else:
            checks.append(
                CheckResult(
                    "protocol",
                    actual == conditions.protocol,
                    f"protocol {actual} {'matches' if actual == conditions.protocol else 'does not match'} {conditions.protocol}",
                )
            )

    if conditions.source_type:
        actual_type = (alert.source_type or "").lower() or None
        if actual_type is None:
            checks.append(CheckResult("source_type", False, "alert source_type is unavailable"))
        else:
            checks.append(
                CheckResult(
                    "source_type",
                    actual_type == conditions.source_type,
                    f"source_type {actual_type} {'matches' if actual_type == conditions.source_type else 'does not match'} {conditions.source_type}",
                )
            )

    if conditions.category:
        candidates = set()
        if alert.alert_category:
            candidates.add(str(alert.alert_category).strip().lower())
        for group in alert.rule_groups or []:
            candidates.add(str(group).strip().lower())
        checks.append(
            CheckResult(
                "category",
                conditions.category in candidates,
                f"category {conditions.category} {'found in' if conditions.category in candidates else 'not found in'} alert category/rule groups",
            )
        )

    if conditions.threshold.count is not None:
        if threshold_count is None:
            checks.append(CheckResult("threshold", False, "matching alert count is unavailable"))
        else:
            checks.append(
                CheckResult(
                    "threshold",
                    threshold_count >= conditions.threshold.count,
                    f"{threshold_count} matching alert(s) in window (required >= {conditions.threshold.count})",
                )
            )

    incident_condition = conditions.incident
    if incident_condition.min_severity is not None or incident_condition.statuses:
        if incident is None:
            checks.append(CheckResult("incident", False, "no incident context was supplied"))
        else:
            if incident_condition.min_severity is not None:
                required = incident_condition.min_severity.value
                passed = _SEVERITY_ORDER.get(incident.severity, -1) >= _SEVERITY_ORDER[required]
                checks.append(
                    CheckResult(
                        "incident_severity",
                        passed,
                        f"incident severity {incident.severity} (minimum {required})",
                    )
                )
            if incident_condition.statuses:
                allowed = [status.value for status in incident_condition.statuses]
                checks.append(
                    CheckResult(
                        "incident_status",
                        incident.status in allowed,
                        f"incident status {incident.status} {'is' if incident.status in allowed else 'is not'} in {', '.join(allowed)}",
                    )
                )

    return MatchResult(matched=all(check.passed for check in checks), checks=checks)
