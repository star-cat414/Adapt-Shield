"""Policy decision value object (Phase 7 decision-making only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from app.models.enums import DecisionType


@dataclass
class PolicyDecision:
    decision_type: DecisionType
    reason: str
    matched_policy_id: UUID | None = None
    matched_policy_name: str | None = None
    intended_action: str | None = None
    approval_required: bool = False
    execution_status: str = "not_applicable"
    evaluation: dict[str, Any] = field(default_factory=dict)
    evaluation_timestamp: datetime | None = None
