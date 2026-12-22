"""Application-level enumerations shared by ORM models and Pydantic schemas."""

from enum import StrEnum


class AlertStatus(StrEnum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    TRIAGED = "triaged"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class IncidentSeverity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    # Phase 6 lifecycle. The Phase 2 "contained" value is retired by migration
    # c6e8b3d5a729 (no incident rows used it); containment/response execution
    # belongs to later phases, not to the incident status lifecycle.
    NEW = "new"
    OPEN = "open"
    INVESTIGATING = "investigating"
    # Phase 11 investigation lifecycle additions. "open" is retained for
    # Phase 6 compatibility; contained/false_positive extend it.
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class BlockedIPSource(StrEnum):
    MANUAL = "manual"
    AUTOMATIC = "automatic"
    POLICY = "policy"


class BlockedIPStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    UNBLOCKED = "unblocked"


class ResponseActionType(StrEnum):
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"
    # Phase 7: policy-engine decision records. Recommendations/decisions are
    # recorded with execution_mode='dry_run' and are never executed in Phase 7.
    POLICY_EVALUATION = "policy_evaluation"


class PolicyActionType(StrEnum):
    BLOCK_IP = "block_ip"
    UNBLOCK_IP = "unblock_ip"
    LOG_ONLY = "log_only"
    IGNORE = "ignore"
    CREATE_INCIDENT = "create_incident"


class DecisionType(StrEnum):
    NO_ACTION = "no_action"
    IGNORE = "ignore"
    LOG_ONLY = "log_only"
    CREATE_INCIDENT = "create_incident"
    REQUIRE_APPROVAL = "require_approval"
    RECOMMEND_BLOCK = "recommend_block"
    RECOMMEND_UNBLOCK = "recommend_unblock"


class ResponseExecutionStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    # Phase 7 decision lifecycle (no execution happens in this phase).
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    NOT_APPLICABLE = "not_applicable"
    # Phase 9 execution lifecycle.
    EXECUTING = "executing"
    UNBLOCK_PENDING = "unblock_pending"


class ResponseMode(StrEnum):
    """Phase 9 automated-response modes (persisted admin configuration)."""

    DRY_RUN = "dry_run"
    APPROVAL_REQUIRED = "approval_required"
    AUTO_BLOCK = "auto_block"


class ResponseExecutionMode(StrEnum):
    MANUAL = "manual"
    AUTOMATIC = "automatic"
    DRY_RUN = "dry_run"


class SystemComponentStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"
