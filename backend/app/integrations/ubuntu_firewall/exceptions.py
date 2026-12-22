"""Safe, categorized errors for the Ubuntu SSH firewall integration.

Messages crossing the API boundary are generic (no hostnames beyond the
configured target, no key paths, no raw SSH/helper output).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from app.core.exceptions import AppError


class FirewallErrorCategory(StrEnum):
    NOT_CONFIGURED = "not_configured"
    DISABLED = "disabled"
    CONNECTION_REFUSED = "connection_refused"
    DNS_ERROR = "dns_error"
    TIMEOUT = "timeout"
    HOST_KEY_MISMATCH = "host_key_mismatch"
    AUTHENTICATION_FAILED = "authentication_failed"
    SSH_ERROR = "ssh_error"
    HELPER_ERROR = "helper_error"
    VERIFICATION_FAILED = "verification_failed"
    INVALID_REQUEST = "invalid_request"


_CATEGORY_STATUS: dict[FirewallErrorCategory, int] = {
    FirewallErrorCategory.NOT_CONFIGURED: 503,
    FirewallErrorCategory.DISABLED: 503,
    FirewallErrorCategory.CONNECTION_REFUSED: 503,
    FirewallErrorCategory.DNS_ERROR: 503,
    FirewallErrorCategory.TIMEOUT: 504,
    FirewallErrorCategory.HOST_KEY_MISMATCH: 502,
    FirewallErrorCategory.AUTHENTICATION_FAILED: 502,
    FirewallErrorCategory.SSH_ERROR: 502,
    FirewallErrorCategory.HELPER_ERROR: 502,
    FirewallErrorCategory.VERIFICATION_FAILED: 502,
    FirewallErrorCategory.INVALID_REQUEST: 422,
}


class FirewallError(AppError):
    """A categorized firewall-integration failure safe to return to clients."""

    def __init__(
        self,
        message: str,
        *,
        category: FirewallErrorCategory,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code=f"firewall_{category.value}",
            status_code=_CATEGORY_STATUS[category],
            details=details,
        )
        self.category = category


def not_configured() -> FirewallError:
    return FirewallError(
        "The Ubuntu firewall integration is not configured on this control plane.",
        category=FirewallErrorCategory.NOT_CONFIGURED,
    )


def disabled() -> FirewallError:
    return FirewallError(
        "The Ubuntu firewall integration is disabled.",
        category=FirewallErrorCategory.DISABLED,
    )


def invalid_request(message: str) -> FirewallError:
    return FirewallError(message, category=FirewallErrorCategory.INVALID_REQUEST)
