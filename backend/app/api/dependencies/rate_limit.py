"""Small fixed-window limiter for admin AI/rule mutations.

This is an in-process guard for the single FastAPI control-plane process. It
complements (never replaces) RBAC, validation and the deployment lock: a user
cannot bypass authorization by repeating a request, and an accidental UI loop
cannot deploy rules repeatedly.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, Request

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.exceptions import AppError
from app.core.permissions import Permission
from app.models.user import User


@dataclass(slots=True)
class _Window:
    count: int
    reset_at: float


_WINDOWS: dict[str, _Window] = {}
_GUARD = threading.Lock()
_MAX_KEYS = 10_000


def enforce_rate_limit(key: str, *, limit: int, window_seconds: int) -> None:
    """Allow up to ``limit`` calls per ``window_seconds`` for ``key``."""
    now = time.monotonic()
    with _GUARD:
        window = _WINDOWS.get(key)
        if window is None or now >= window.reset_at:
            window = _Window(count=1, reset_at=now + window_seconds)
        elif window.count >= limit:
            retry_after = max(1, math.ceil(window.reset_at - now))
            raise AppError(
                "Too many requests. Wait briefly and retry.",
                code="rate_limited",
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        else:
            window.count += 1
        _WINDOWS[key] = window
        if len(_WINDOWS) > _MAX_KEYS:
            expired = [name for name, value in _WINDOWS.items() if now >= value.reset_at]
            for name in expired:
                _WINDOWS.pop(name, None)


def reset_rate_limits() -> None:
    """Clear counters (test/setup helper only)."""
    with _GUARD:
        _WINDOWS.clear()


def limit_mutations(action: str, *, deployment: bool = False) -> Callable[..., None]:
    """Require admin permission and apply the configured per-action limit."""

    def dependency(
        request: Request,
        settings: Settings = Depends(get_settings),
        user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    ) -> None:
        limit = (
            settings.ai_deployment_rate_limit
            if deployment
            else settings.ai_mutation_rate_limit
        )
        enforce_rate_limit(
            f"{action}:{user.id}",
            limit=limit,
            window_seconds=settings.ai_rate_limit_window_seconds,
        )
        request.state.rate_limit_action = action

    return dependency
