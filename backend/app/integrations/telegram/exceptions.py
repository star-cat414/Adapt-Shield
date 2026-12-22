"""Telegram integration error types (Phase 16)."""

from __future__ import annotations

from enum import StrEnum


class TelegramErrorCategory(StrEnum):
    NOT_CONFIGURED = "not_configured"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UNAUTHORIZED = "unauthorized"
    API_ERROR = "api_error"


class TelegramError(Exception):
    def __init__(self, message: str, *, category: TelegramErrorCategory) -> None:
        super().__init__(message)
        self.message = message
        self.category = category
