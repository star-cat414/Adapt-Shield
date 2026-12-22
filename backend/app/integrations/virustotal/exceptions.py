"""VirusTotal integration error types (Phase 16).

Every category is safe to log (no key, no full URL with secrets). Callers map
errors to an ``unknown`` reputation; an error is never treated as malicious.
"""

from __future__ import annotations

from enum import StrEnum


class VirusTotalErrorCategory(StrEnum):
    NOT_CONFIGURED = "not_configured"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UNAUTHORIZED = "unauthorized"
    NOT_FOUND = "not_found"
    API_ERROR = "api_error"
    INVALID_RESPONSE = "invalid_response"


class VirusTotalError(Exception):
    def __init__(self, message: str, *, category: VirusTotalErrorCategory) -> None:
        super().__init__(message)
        self.message = message
        self.category = category


def not_configured() -> VirusTotalError:
    return VirusTotalError(
        "VirusTotal is not configured.",
        category=VirusTotalErrorCategory.NOT_CONFIGURED,
    )


def invalid_response(detail: str = "unexpected payload") -> VirusTotalError:
    return VirusTotalError(
        f"VirusTotal returned an invalid response ({detail}).",
        category=VirusTotalErrorCategory.INVALID_RESPONSE,
    )
