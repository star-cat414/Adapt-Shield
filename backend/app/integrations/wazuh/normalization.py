"""Normalize Wazuh Indexer documents into the Phase 2 ``Alert`` shape.

Wazuh remains the source of truth. The original document body is preserved verbatim in
``raw_alert``; only derived fields are copied into typed columns. Malformed documents are
rejected with :class:`InvalidWazuhAlert` so a synchronization run can skip them safely.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

_PROTOCOL_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,16}$")


class InvalidWazuhAlert(ValueError):
    """A document lacks required fields or contains invalid values."""


@dataclass(slots=True)
class NormalizedAlert:
    wazuh_alert_id: str
    rule_id: str
    rule_level: int
    rule_description: str
    alert_timestamp: datetime
    raw_alert: dict[str, Any]
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    manager_name: str | None = None
    decoder_name: str | None = None
    rule_groups: list[str] = field(default_factory=list)
    index: str | None = None
    # Phase 5 source-specific derivations. Everything remains available in
    # ``raw_alert``; these typed fields only mirror values that are useful for
    # querying and display.
    source_type: str | None = None
    alert_category: str | None = None
    http_method: str | None = None
    http_status_code: int | None = None
    request_path: str | None = None


def normalize_wazuh_alert(hit: dict[str, Any]) -> NormalizedAlert:
    if not isinstance(hit, dict):
        raise InvalidWazuhAlert("The alert document must be an object.")

    source = hit.get("_source")
    if not isinstance(source, dict):
        raise InvalidWazuhAlert("The alert document has no _source object.")

    rule = source.get("rule")
    if not isinstance(rule, dict):
        raise InvalidWazuhAlert("The alert document has no rule object.")

    rule_id = _required_text(rule.get("id"))
    rule_description = _required_text(rule.get("description"))
    try:
        rule_level = int(rule.get("level"))
    except (TypeError, ValueError):
        raise InvalidWazuhAlert("The rule level is not an integer.") from None
    if not 0 <= rule_level <= 15:
        raise InvalidWazuhAlert("The rule level is outside the Wazuh 0-15 range.")

    alert_id = _required_text(hit.get("_id")) if hit.get("_id") else None
    source_id = source.get("id")
    if source_id is not None and str(source_id).strip():
        alert_id = str(source_id).strip()
    if not alert_id:
        raise InvalidWazuhAlert("The alert document has no stable identifier.")
    alert_id = alert_id[:128]

    timestamp = _parse_timestamp(source.get("@timestamp") or source.get("timestamp"))

    data = source.get("data") if isinstance(source.get("data"), dict) else {}
    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    manager = source.get("manager") if isinstance(source.get("manager"), dict) else {}
    decoder = source.get("decoder") if isinstance(source.get("decoder"), dict) else {}

    groups = rule.get("groups")
    rule_groups = [str(group) for group in groups] if isinstance(groups, list) else []

    decoder_name = _optional_text(decoder.get("name"))
    nested_alert = _nested_dict(data, "alert") or _nested_dict(source, "alert")

    return NormalizedAlert(
        wazuh_alert_id=alert_id,
        rule_id=rule_id[:64],
        rule_level=rule_level,
        rule_description=rule_description,
        alert_timestamp=timestamp,
        raw_alert=copy.deepcopy(source),
        source_ip=_valid_ip(
            _first_multi(
                (data, nested_alert, source),
                ("srcip", "src_ip", "srcIp", "src"),
            )
        ),
        destination_ip=_valid_ip(
            _first_multi(
                (data, nested_alert, source),
                ("dstip", "dst_ip", "dstIp", "dst", "dest_ip", "destination_ip"),
            )
        ),
        source_port=_valid_port(
            _first_multi((data, nested_alert, source), ("srcport", "src_port", "sport"))
        ),
        destination_port=_valid_port(
            _first_multi(
                (data, nested_alert, source),
                ("dstport", "dst_port", "dport", "dest_port", "destination_port"),
            )
        ),
        protocol=_valid_protocol(
            _first_multi(
                (data, nested_alert, source),
                ("protocol", "proto", "app_protocol"),
            )
        ),
        agent_id=_optional_text(agent.get("id")),
        agent_name=_optional_text(agent.get("name")),
        manager_name=_optional_text(manager.get("name")),
        decoder_name=decoder_name,
        rule_groups=rule_groups,
        index=_optional_text(hit.get("_index")),
        source_type=_detect_source_type(decoder_name, rule_groups, nested_alert),
        alert_category=_optional_text(
            _first_multi(
                (nested_alert, data),
                ("category", "alert_category", "classification"),
            )
        ),
        http_method=_valid_http_method(
            _first_multi(
                (data, nested_alert),
                ("http_method", "request_method", "httpMethod", "method"),
            )
        ),
        http_status_code=_valid_http_status(
            _first_multi(
                (data, nested_alert),
                ("http_status", "http_status_code", "status_code", "status"),
            )
        ),
        request_path=_request_path_value(
            _first_multi(
                (data, nested_alert),
                ("url", "request_path", "request_uri", "path", "uri"),
            )
        ),
    )


def severity_for_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


def alert_to_dto(
    alert: NormalizedAlert,
    *,
    include_raw: bool = False,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "alert_id": alert.wazuh_alert_id,
        "index": alert.index,
        "timestamp": alert.alert_timestamp,
        "rule_id": alert.rule_id,
        "rule_level": alert.rule_level,
        "rule_description": alert.rule_description,
        "severity": severity_for_level(alert.rule_level),
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "source_port": alert.source_port,
        "destination_port": alert.destination_port,
        "protocol": alert.protocol,
        "agent_id": alert.agent_id,
        "agent_name": alert.agent_name,
        "manager_name": alert.manager_name,
        "decoder_name": alert.decoder_name,
        "rule_groups": alert.rule_groups,
    }
    data["source_type"] = alert.source_type
    data["alert_category"] = alert.alert_category
    data["http_method"] = alert.http_method
    data["http_status_code"] = alert.http_status_code
    data["request_path"] = alert.request_path
    if include_raw:
        data["raw_alert"] = alert.raw_alert
    return data


def _required_text(value: Any) -> str:
    text = _optional_text(value)
    if text is None:
        raise InvalidWazuhAlert("A required alert field is missing.")
    return text


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _first(data: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = data.get(key)
        if value is not None and str(value).strip():
            return value
    return None


def _first_multi(
    sources: tuple[dict[str, Any] | None, ...], keys: tuple[str, ...]
) -> Any:
    """Return the first non-empty value across candidate objects, in order."""

    for candidate in sources:
        if not isinstance(candidate, dict):
            continue
        value = _first(candidate, keys)
        if value is not None:
            return value
    return None


def _nested_dict(parent: dict[str, Any], key: str) -> dict[str, Any] | None:
    value = parent.get(key)
    return value if isinstance(value, dict) else None


def _detect_source_type(
    decoder_name: str | None,
    rule_groups: list[str],
    nested_alert: dict[str, Any] | None,
) -> str:
    decoder = (decoder_name or "").lower()
    groups = {str(group).strip().lower() for group in rule_groups}
    has_suricata_signature = bool(
        isinstance(nested_alert, dict)
        and _optional_text(nested_alert.get("signature")) is not None
    )
    if "suricata" in decoder or "suricata" in groups or has_suricata_signature:
        return "suricata"
    if "nginx" in decoder or "nginx" in groups:
        return "nginx"
    if decoder or groups:
        return "wazuh"
    return "unknown"


def _valid_http_method(value: Any) -> str | None:
    text = _optional_text(value)
    if text is None:
        return None
    method = text.upper()
    if not re.fullmatch(r"[A-Z]{1,16}", method):
        return None
    return method


def _valid_http_status(value: Any) -> int | None:
    if value is None:
        return None
    try:
        status = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def _request_path_value(value: Any) -> str | None:
    text = _optional_text(value)
    return text[:1024] if text is not None else None


def _valid_ip(value: Any) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def _valid_port(value: Any) -> int | None:
    if value is None:
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _valid_protocol(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not _PROTOCOL_PATTERN.fullmatch(text):
        return None
    return text.lower()


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise InvalidWazuhAlert("The alert timestamp is missing.")
    text = value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise InvalidWazuhAlert("The alert timestamp is not ISO 8601.") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
