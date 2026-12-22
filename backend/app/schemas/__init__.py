"""Pydantic request/response contracts."""

from app.schemas.alert import AlertCreate, AlertRead
from app.schemas.audit_log import AuditLogCreate, AuditLogRead
from app.schemas.auth import (
    ChangePasswordRequest,
    CurrentUser,
    LoginRequest,
    MessageResponse,
    TokenResponse,
)
from app.schemas.blocked_ip import BlockedIPCreate, BlockedIPRead
from app.schemas.database_health import DatabaseHealthResponse
from app.schemas.health import ComponentHealth, HealthResponse
from app.schemas.incident import (
    IncidentCreate,
    IncidentDetail,
    IncidentListResponse,
    IncidentNoteCreateRequest,
    IncidentNoteRead,
    IncidentRead,
    IncidentStatistics,
    IncidentSummary,
    TimelineEvent,
    TimelineResponse,
)
from app.schemas.policy import PolicyCreate, PolicyRead
from app.schemas.response_action import ResponseActionCreate, ResponseActionRead
from app.schemas.role import RoleCreate, RoleRead
from app.schemas.system_status import SystemStatusCreate, SystemStatusRead
from app.schemas.user import (
    UserAdminCreate,
    UserAdminUpdate,
    UserCreate,
    UserRead,
    UserRolesUpdate,
    UserStatusUpdate,
)
from app.schemas.wazuh import (
    WazuhAgent,
    WazuhAgentList,
    WazuhAlertDetail,
    WazuhAlertSearchResponse,
    WazuhAlertSummary,
    WazuhConnectionStatus,
    WazuhHealthResponse,
    WazuhManagerInfo,
    WazuhSyncRequest,
    WazuhSyncStats,
)

__all__ = [
    "AlertCreate",
    "AlertRead",
    "AuditLogCreate",
    "AuditLogRead",
    "BlockedIPCreate",
    "BlockedIPRead",
    "ChangePasswordRequest",
    "ComponentHealth",
    "CurrentUser",
    "DatabaseHealthResponse",
    "HealthResponse",
    "IncidentCreate",
    "IncidentDetail",
    "IncidentListResponse",
    "IncidentNoteCreateRequest",
    "IncidentNoteRead",
    "IncidentRead",
    "IncidentStatistics",
    "IncidentSummary",
    "TimelineEvent",
    "TimelineResponse",
    "LoginRequest",
    "MessageResponse",
    "PolicyCreate",
    "PolicyRead",
    "ResponseActionCreate",
    "ResponseActionRead",
    "RoleCreate",
    "RoleRead",
    "SystemStatusCreate",
    "SystemStatusRead",
    "TokenResponse",
    "UserAdminCreate",
    "UserAdminUpdate",
    "UserCreate",
    "UserRead",
    "UserRolesUpdate",
    "UserStatusUpdate",
    "WazuhAgent",
    "WazuhAgentList",
    "WazuhAlertDetail",
    "WazuhAlertSearchResponse",
    "WazuhAlertSummary",
    "WazuhConnectionStatus",
    "WazuhHealthResponse",
    "WazuhManagerInfo",
    "WazuhSyncRequest",
    "WazuhSyncStats",
]
