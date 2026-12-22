"""Effective-condition derivation and IP safety helpers."""

from __future__ import annotations

import ipaddress
from typing import Any

from pydantic import ValidationError

from app.core.config import Settings
from app.core.exceptions import BusinessRuleError
from app.models.policy import Policy
from app.services.policy_engine.exceptions import InvalidPolicyConditions
from app.services.policy_engine.schemas import (
    PolicyConditions,
    canonical_ip_or_network,
)


def effective_conditions(policy: Policy) -> PolicyConditions:
    """Return the validated conditions for a policy.

    Stored declarative conditions win; the legacy Phase 2 threshold columns
    (`severity_threshold`, `max_alert_count`, `time_window_seconds`) fill any
    gaps so policies created before Phase 7 keep working unchanged.
    """

    raw = policy.conditions if isinstance(policy.conditions, dict) else {}
    try:
        conditions = PolicyConditions.model_validate(raw)
    except ValidationError as exc:
        raise InvalidPolicyConditions(str(exc)) from None

    if conditions.rule.min_level is None:
        conditions.rule.min_level = int(policy.severity_threshold)
    if conditions.threshold.count is None:
        conditions.threshold.count = int(policy.max_alert_count)
    if conditions.threshold.window_seconds is None:
        conditions.threshold.window_seconds = int(policy.time_window_seconds)
    return conditions


def canonical_ip_list(values: list[str] | None, *, label: str) -> list[str]:
    """Validate and canonicalize a list of IP/CIDR strings for policy storage."""

    normalized: list[str] = []
    for value in values or []:
        try:
            canonical = canonical_ip_or_network(str(value))
        except ValueError:
            raise BusinessRuleError(f"{label} contains an invalid IP or CIDR value.") from None
        if canonical not in normalized:
            normalized.append(canonical)
    if len(normalized) > 100:
        raise BusinessRuleError(f"{label} must not contain more than 100 entries.")
    return normalized


def parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if value is None:
        return None
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def ip_matches_entries(ip: Any, entries: list[str] | None) -> bool:
    """True when `ip` equals an entry or falls inside a CIDR entry."""

    address = parse_ip(ip)
    if address is None:
        return False
    for entry in entries or []:
        try:
            if "/" in entry:
                if address in ipaddress.ip_network(entry, strict=False):
                    return True
            elif address == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def protected_reason(ip: Any, settings: Settings) -> str | None:
    """Return why an address must never be block-recommended, or None.

    Built-in protections cover loopback, unspecified, multicast, broadcast
    and link-local addresses. Deployment-specific management/trusted
    addresses come exclusively from `PROTECTED_IPS` / `PROTECTED_CIDRS`
    configuration — no environment addresses are hardcoded. Private/public
    classification alone is deliberately *not* a protection reason.
    """

    address = parse_ip(ip)
    if address is None:
        return "target IP is missing or invalid"
    if str(address) == "255.255.255.255":
        return "broadcast address is protected"
    if address.is_loopback:
        return "loopback address is protected"
    if address.is_unspecified:
        return "unspecified address is protected"
    if address.is_multicast:
        return "multicast address is protected"
    if address.is_link_local:
        return "link-local address is protected"

    configured_ips = {str(parse_ip(value)) for value in settings.protected_ips}
    if str(address) in configured_ips:
        return "address is in protected IP configuration"
    for cidr in settings.protected_cidrs:
        try:
            if address in ipaddress.ip_network(cidr, strict=False):
                return "address is in a protected CIDR range"
        except ValueError:
            continue
    return None
