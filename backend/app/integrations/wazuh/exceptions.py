"""Safe, categorized errors for the Wazuh integration.

Every failure that crosses the API boundary is translated into one of these categories.
Raw upstream bodies, URLs, credentials and stack traces never reach the client.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from app.core.exceptions import AppError


class WazuhErrorCategory(StrEnum):
    NOT_CONFIGURED = "not_configured"
    CONNECTION_REFUSED = "connection_refused"
    DNS_ERROR = "dns_error"
    TIMEOUT = "timeout"
    TLS_ERROR = "tls_error"
    AUTHENTICATION_FAILED = "authentication_failed"
    FORBIDDEN = "forbidden"
    RESOURCE_NOT_FOUND = "not_found"
    INDEX_NOT_FOUND = "index_not_found"
    RATE_LIMITED = "rate_limited"
    SERVER_ERROR = "server_error"
    INVALID_RESPONSE = "invalid_response"
    INVALID_REQUEST = "invalid_request"


_CATEGORY_STATUS: dict[WazuhErrorCategory, int] = {
    WazuhErrorCategory.NOT_CONFIGURED: 503,
    WazuhErrorCategory.CONNECTION_REFUSED: 503,
    WazuhErrorCategory.DNS_ERROR: 503,
    WazuhErrorCategory.TIMEOUT: 504,
    WazuhErrorCategory.TLS_ERROR: 502,
    WazuhErrorCategory.AUTHENTICATION_FAILED: 502,
    WazuhErrorCategory.FORBIDDEN: 502,
    WazuhErrorCategory.RESOURCE_NOT_FOUND: 404,
    WazuhErrorCategory.INDEX_NOT_FOUND: 502,
    WazuhErrorCategory.RATE_LIMITED: 503,
    WazuhErrorCategory.SERVER_ERROR: 502,
    WazuhErrorCategory.INVALID_RESPONSE: 502,
    WazuhErrorCategory.INVALID_REQUEST: 422,
}


class WazuhError(AppError):
    """A categorized upstream failure that is safe to return to an API client."""

    def __init__(
        self,
        message: str,
        *,
        category: WazuhErrorCategory,
        details: Any = None,
        retry_after: int | None = None,
    ) -> None:
        headers = {"Retry-After": str(retry_after)} if retry_after is not None else None
        super().__init__(
            message,
            code=f"wazuh_{category.value}",
            status_code=_CATEGORY_STATUS[category],
            details=details,
            headers=headers,
        )
        self.category = category


def not_configured(component: str) -> WazuhError:
    return WazuhError(
        f"The Wazuh {component} is not configured on this control plane.",
        category=WazuhErrorCategory.NOT_CONFIGURED,
    )


def invalid_request(message: str) -> WazuhError:
    return WazuhError(message, category=WazuhErrorCategory.INVALID_REQUEST)


def invalid_response(component: str) -> WazuhError:
    return WazuhError(
        f"The Wazuh {component} returned an unexpected response.",
        category=WazuhErrorCategory.INVALID_RESPONSE,
    )
