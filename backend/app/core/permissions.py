"""Role and permission definitions for backend-enforced RBAC.

Roles are stored in PostgreSQL. Authorization always derives permissions from the roles
loaded for the authenticated database user; roles or user identifiers supplied by the
client are never trusted.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum


class RoleName(StrEnum):
    """Canonical role names stored in the ``roles`` table."""

    ADMINISTRATOR = "administrator"
    ANALYST = "analyst"
    OPERATOR = "operator"
    VIEWER = "viewer"


class Permission(StrEnum):
    """Fine-grained capabilities enforced by FastAPI dependencies."""

    USERS_READ = "users:read"
    USERS_CREATE = "users:create"
    USERS_UPDATE = "users:update"
    USERS_DEACTIVATE = "users:deactivate"
    USERS_ASSIGN_ROLES = "users:assign_roles"

    ALERTS_READ = "alerts:read"
    ALERTS_UPDATE = "alerts:update"

    WAZUH_READ = "wazuh:read"
    WAZUH_SYNC = "wazuh:sync"

    INCIDENTS_READ = "incidents:read"
    INCIDENTS_CREATE = "incidents:create"
    INCIDENTS_UPDATE = "incidents:update"
    INCIDENTS_ASSIGN = "incidents:assign"

    FIREWALL_READ = "firewall:read"
    FIREWALL_EXECUTE = "firewall:execute"

    RESPONSE_ACTIONS_READ = "response_actions:read"

    POLICIES_READ = "policies:read"
    POLICIES_MANAGE = "policies:manage"

    WHITELIST_READ = "whitelist:read"
    WHITELIST_MANAGE = "whitelist:manage"

    AUDIT_READ = "audit:read"
    REPORTS_READ = "reports:read"

    SYSTEM_HEALTH_READ = "system:health"
    SYSTEM_SETTINGS_MANAGE = "system:settings"


# Least privilege: each role receives only the capabilities listed for it. The
# administrator role intentionally receives every known permission.
ROLE_PERMISSIONS: dict[RoleName, frozenset[Permission]] = {
    RoleName.ADMINISTRATOR: frozenset(Permission),
    RoleName.ANALYST: frozenset(
        {
            Permission.ALERTS_READ,
            Permission.ALERTS_UPDATE,
            Permission.WAZUH_READ,
            Permission.INCIDENTS_READ,
            Permission.INCIDENTS_CREATE,
            Permission.INCIDENTS_UPDATE,
            Permission.INCIDENTS_ASSIGN,
            Permission.POLICIES_READ,
            Permission.FIREWALL_READ,
            Permission.RESPONSE_ACTIONS_READ,
            Permission.REPORTS_READ,
            Permission.WHITELIST_READ,
        }
    ),
    RoleName.OPERATOR: frozenset(
        {
            Permission.ALERTS_READ,
            Permission.ALERTS_UPDATE,
            Permission.WAZUH_READ,
            Permission.WAZUH_SYNC,
            Permission.INCIDENTS_READ,
            Permission.POLICIES_READ,
            Permission.FIREWALL_READ,
            Permission.FIREWALL_EXECUTE,
            Permission.RESPONSE_ACTIONS_READ,
            Permission.WHITELIST_READ,
        }
    ),
    # Read-only legacy role retained from Phase 2. It cannot mutate anything.
    RoleName.VIEWER: frozenset(
        {
            Permission.ALERTS_READ,
            Permission.WAZUH_READ,
            Permission.INCIDENTS_READ,
            Permission.FIREWALL_READ,
            Permission.RESPONSE_ACTIONS_READ,
            Permission.REPORTS_READ,
            Permission.WHITELIST_READ,
        }
    ),
}


def permissions_for_roles(role_names: Iterable[str]) -> frozenset[Permission]:
    """Return the union of permissions for the supplied role names.

    Unknown role names contribute no permissions, so a misconfigured role fails closed.
    """

    granted: set[Permission] = set()
    for name in role_names:
        try:
            role = RoleName(name)
        except ValueError:
            continue
        granted.update(ROLE_PERMISSIONS[role])
    return frozenset(granted)


def has_permissions(role_names: Iterable[str], required: Iterable[Permission]) -> bool:
    """Return ``True`` only when every required permission is granted."""

    granted = permissions_for_roles(role_names)
    return all(permission in granted for permission in required)
