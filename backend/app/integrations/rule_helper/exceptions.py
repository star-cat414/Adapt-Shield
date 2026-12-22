"""Errors for the Ubuntu rule-helper integration (mirrors firewall errors)."""

from __future__ import annotations

from enum import StrEnum


class RuleHelperErrorCategory(StrEnum):
    NOT_CONFIGURED = "not_configured"
    AUTHENTICATION_FAILED = "authentication_failed"
    HOST_KEY_MISMATCH = "host_key_mismatch"
    TIMEOUT = "timeout"
    DNS_ERROR = "dns_error"
    CONNECTION_REFUSED = "connection_refused"
    SSH_ERROR = "ssh_error"
    VALIDATION_FAILED = "validation_failed"
    INSTALL_FAILED = "install_failed"
    DUPLICATE_RULE = "duplicate_rule"
    NOT_FOUND = "not_found"
    PROTOCOL_ERROR = "protocol_error"


class RuleHelperError(Exception):
    def __init__(self, message: str, *, category: RuleHelperErrorCategory) -> None:
        super().__init__(message)
        self.message = message
        self.category = category
