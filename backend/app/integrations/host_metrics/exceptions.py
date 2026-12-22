"""Restricted Ubuntu host-metrics helper errors (safe categories only)."""

from enum import StrEnum


class HostMetricsErrorCategory(StrEnum):
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"
    HOST_KEY_MISMATCH = "host_key_mismatch"
    AUTHENTICATION_FAILED = "authentication_failed"
    TIMEOUT = "timeout"
    CONNECTION_REFUSED = "connection_refused"
    DNS_ERROR = "dns_error"
    SSH_ERROR = "ssh_error"
    HELPER_ERROR = "helper_error"
    INVALID_RESPONSE = "invalid_response"


class HostMetricsError(Exception):
    def __init__(self, message: str, *, category: HostMetricsErrorCategory) -> None:
        super().__init__(message)
        self.message = message
        self.category = category
