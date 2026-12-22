"""Minimal Telegram Bot API client (Phase 16).

Backend-only. The bot token is embedded in the request path by Telegram's API
design, so this module never logs the URL, token, or chat id. TLS verification
stays on and every failure maps to a safe category.
"""

from __future__ import annotations

import httpx

from app.integrations.telegram.exceptions import TelegramError, TelegramErrorCategory


class TelegramClient:
    def __init__(
        self,
        *,
        bot_token: str,
        chat_id: str,
        base_url: str = "https://api.telegram.org",
        timeout: float = 10.0,
        max_attempts: int = 2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not bot_token.strip() or not chat_id.strip():
            raise TelegramError(
                "Telegram is not configured.",
                category=TelegramErrorCategory.NOT_CONFIGURED,
            )
        self._token = bot_token
        self._chat_id = chat_id
        self._base_url = base_url.rstrip("/")
        self._max_attempts = max(1, max_attempts)
        self._client = httpx.Client(timeout=timeout, verify=True, transport=transport)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "TelegramClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @classmethod
    def from_settings(cls, settings: object) -> "TelegramClient":
        if not getattr(settings, "telegram_configured", False):
            raise TelegramError(
                "Telegram is not configured.",
                category=TelegramErrorCategory.NOT_CONFIGURED,
            )
        return cls(
            bot_token=str(getattr(settings, "telegram_bot_token").get_secret_value()),
            chat_id=str(getattr(settings, "telegram_chat_id")),
            timeout=float(getattr(settings, "telegram_timeout_seconds")),
            max_attempts=int(getattr(settings, "telegram_max_attempts")),
        )

    def send_message(self, text: str) -> None:
        url = f"{self._base_url}/bot{self._token}/sendMessage"
        payload = {
            "chat_id": self._chat_id,
            "text": text[:4000],
            "disable_web_page_preview": True,
        }
        last_error: TelegramError | None = None
        for attempt in range(1, self._max_attempts + 1):
            try:
                response = self._client.post(url, json=payload)
            except httpx.TimeoutException as exc:
                last_error = TelegramError(
                    "Telegram request timed out.",
                    category=TelegramErrorCategory.TIMEOUT,
                )
                if attempt < self._max_attempts:
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                raise TelegramError(
                    "Telegram transport error.",
                    category=TelegramErrorCategory.API_ERROR,
                ) from exc

            if response.status_code == 429:
                raise TelegramError(
                    "Telegram rate limit exceeded.",
                    category=TelegramErrorCategory.RATE_LIMITED,
                )
            if response.status_code in {401, 403, 404}:
                raise TelegramError(
                    "Telegram rejected the bot token or chat id.",
                    category=TelegramErrorCategory.UNAUTHORIZED,
                )
            if response.status_code >= 500:
                last_error = TelegramError(
                    f"Telegram returned HTTP {response.status_code}.",
                    category=TelegramErrorCategory.API_ERROR,
                )
                if attempt < self._max_attempts:
                    continue
                raise last_error
            if response.status_code >= 400:
                raise TelegramError(
                    f"Telegram returned HTTP {response.status_code}.",
                    category=TelegramErrorCategory.API_ERROR,
                )
            return
        raise last_error or TelegramError(
            "Telegram delivery failed.",
            category=TelegramErrorCategory.API_ERROR,
        )
