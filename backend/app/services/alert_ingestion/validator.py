"""Validation helpers for normalized alerts.

The Phase 4 normalizer already coerces most fields defensively (invalid IPs and
ports become ``None`` instead of aborting the document). This module is the
second, explicit line of defence used by the Phase 5 ingestion pipeline: it
re-checks every normalized value so a malformed document is counted as invalid
and skipped without ever crashing the whole batch.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from app.integrations.wazuh.normalization import NormalizedAlert


def validate_ip(value: Any) -> str | None:
    """Return the canonical string form of an IPv4/IPv6 address, else ``None``."""

    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def validate_port(value: Any) -> int | None:
    """Return the port when it is an integer in 1..65535, else ``None``."""

    if value is None:
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def validate_http_status(value: Any) -> int | None:
    """Return the HTTP status code when plausible (100..599), else ``None``."""

    if value is None:
        return None
    try:
        status = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def validate_normalized(alert: NormalizedAlert) -> list[str]:
    """Return human-readable validation errors for a normalized alert.

    An empty list means the alert is safe to persist. Field-level problems that
    the normalizer already repaired (invalid IP/port replaced with ``None``) do
    not reappear here; this catches structural problems such as an out-of-range
    rule level, a naive timestamp, or values exceeding column limits.
    """

    errors: list[str] = []
    if not alert.wazuh_alert_id:
        errors.append("missing alert identifier")
    elif len(alert.wazuh_alert_id) > 128:
        errors.append("alert identifier exceeds 128 characters")
    if not alert.rule_id:
        errors.append("missing rule id")
    elif len(alert.rule_id) > 64:
        errors.append("rule id exceeds 64 characters")
    if not 0 <= alert.rule_level <= 15:
        errors.append("rule level outside 0..15")
    if not alert.rule_description:
        errors.append("missing rule description")
    if alert.alert_timestamp.tzinfo is None:
        errors.append("alert timestamp is not timezone-aware")
    if alert.source_ip is not None and validate_ip(alert.source_ip) is None:
        errors.append("invalid source IP")
    if alert.destination_ip is not None and validate_ip(alert.destination_ip) is None:
        errors.append("invalid destination IP")
    for label, port in (
        ("source port", alert.source_port),
        ("destination port", alert.destination_port),
    ):
        if port is not None and validate_port(port) is None:
            errors.append(f"invalid {label}")
    if alert.http_status_code is not None and validate_http_status(alert.http_status_code) is None:
        errors.append("invalid HTTP status code")
    if not isinstance(alert.raw_alert, dict):
        errors.append("raw alert is not an object")
    return errors
