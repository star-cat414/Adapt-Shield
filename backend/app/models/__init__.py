"""Import every ORM model so SQLAlchemy metadata is complete.

Alembic imports this module before reading ``Base.metadata``.
"""

from app.models.ai_intelligence import (
    AiRuleRecommendation,
    AttackPattern,
    DetectionRule,
    DetectionRuleVersion,
    RuleAnalystFeedback,
    RuleInstallationHistory,
    RuleSimulationResult,
    RuleValidationResult,
)
from app.models.alert import Alert
from app.models.associations import incident_alerts, user_roles
from app.models.audit_log import AuditLog
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.latency_measurement import LatencyMeasurement
from app.models.incident_evidence import IncidentEvidence
from app.models.incident_note import IncidentNote
from app.models.ip_reputation import IPReputationCache
from app.models.ip_whitelist import IPWhitelist
from app.models.notification import Notification, NotificationPreference
from app.models.notification_delivery import NotificationDelivery
from app.models.policy import Policy
from app.models.response_action import ResponseAction
from app.models.role import Role
from app.models.scan_job import ScanJob, ScanResult
from app.models.threat_indicator import ThreatIndicator
from app.models.system_status import SystemStatus
from app.models.user import User

__all__ = [
    "AiRuleRecommendation",
    "Alert",
    "AttackPattern",
    "AuditLog",
    "BlockedIP",
    "DetectionRule",
    "DetectionRuleVersion",
    "Incident",
    "IncidentEvidence",
    "LatencyMeasurement",
    "IncidentNote",
    "IPReputationCache",
    "IPWhitelist",
    "Notification",
    "NotificationDelivery",
    "NotificationPreference",
    "Policy",
    "ResponseAction",
    "RuleAnalystFeedback",
    "RuleInstallationHistory",
    "RuleSimulationResult",
    "RuleValidationResult",
    "ScanJob",
    "ScanResult",
    "Role",
    "SystemStatus",
    "ThreatIndicator",
    "User",
    "incident_alerts",
    "user_roles",
]
