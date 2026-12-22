"""Telegram integration package (Phase 16)."""

from app.integrations.telegram.client import TelegramClient
from app.integrations.telegram.exceptions import TelegramError, TelegramErrorCategory

__all__ = ["TelegramClient", "TelegramError", "TelegramErrorCategory"]
