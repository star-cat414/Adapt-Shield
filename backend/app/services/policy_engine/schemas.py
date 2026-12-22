"""Declarative policy condition schema (Phase 7).

Conditions are validated data only — never Python, SQL, shell commands or
any other executable content. Unknown keys are rejected (`extra="forbid"` via
:class:`InputModel`), IP/CIDR values are canonicalized, and numeric ranges
are bounded. Absent conditions simply do not participate in matching; see
:mod:`.matcher` for the AND semantics (every present condition must pass).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import Field, field_validator, model_validator

from app.models.enums import IncidentSeverity, IncidentStatus
from app.schemas.base import InputModel

_PROTOCOL_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,16}$")
_RULE_ID_PATTERN = re.compile(r"^\d{1,10}$")


def canonical_ip_or_network(value: str) -> str:
    """Canonicalize an IP address or CIDR network string, or raise ValueError."""

    text = str(value).strip()
    if not text:
        raise ValueError("IP or CIDR value must not be empty.")
    if "/" in text:
        return str(ipaddress.ip_network(text, strict=False))
    return str(ipaddress.ip_address(text))


class RuleCondition(InputModel):
    min_level: int | None = Field(default=None, ge=0, le=15)
    max_level: int | None = Field(default=None, ge=0, le=15)
    ids: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("ids")
    @classmethod
    def validate_rule_ids(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            text = str(value).strip()
            if not _RULE_ID_PATTERN.fullmatch(text):
                raise ValueError(f"Invalid Wazuh rule ID: {text!r}.")
            if text not in normalized:
                normalized.append(text)
        return normalized

    @model_validator(mode="after")
    def validate_level_range(self) -> "RuleCondition":
        if (
            self.min_level is not None
            and self.max_level is not None
            and self.min_level > self.max_level
        ):
            raise ValueError("rule.min_level must not exceed rule.max_level.")
        return self


class IpCondition(InputModel):
    ip: str | None = Field(default=None, max_length=64)
    cidrs: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        return canonical_ip_or_network(str(value))

    @field_validator("cidrs")
    @classmethod
    def validate_cidrs(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            canonical = canonical_ip_or_network(str(value))
            if canonical not in normalized:
                normalized.append(canonical)
        return normalized


class ThresholdCondition(InputModel):
    count: int | None = Field(default=None, ge=1, le=10_000)
    window_seconds: int | None = Field(default=None, ge=1, le=86_400)


class IncidentCondition(InputModel):
    min_severity: IncidentSeverity | None = None
    statuses: list[IncidentStatus] = Field(default_factory=list, max_length=5)


class PolicyConditions(InputModel):
    """All present conditions must pass (logical AND)."""

    rule: RuleCondition = Field(default_factory=RuleCondition)
    source: IpCondition = Field(default_factory=IpCondition)
    destination: IpCondition = Field(default_factory=IpCondition)
    protocol: str | None = Field(default=None, max_length=16)
    source_type: Literal["suricata", "nginx", "wazuh", "unknown"] | None = None
    category: str | None = Field(default=None, max_length=128)
    threshold: ThresholdCondition = Field(default_factory=ThresholdCondition)
    incident: IncidentCondition = Field(default_factory=IncidentCondition)

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        text = str(value).strip()
        if not _PROTOCOL_PATTERN.fullmatch(text):
            raise ValueError("Invalid protocol value.")
        return text.lower()

    @field_validator("category")
    @classmethod
    def validate_category(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        return str(value).strip().lower()
