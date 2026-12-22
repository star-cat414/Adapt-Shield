"""Authentication dependencies."""

from __future__ import annotations

import logging
import secrets

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.core.exceptions import CsrfValidationError, InvalidTokenError
from app.core.security import TokenError, decode_access_token
from app.db.session import get_db
from app.models.user import User

logger = logging.getLogger("air.auth.dependencies")

bearer_scheme = HTTPBearer(auto_error=False)

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _token_from_request(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> tuple[str | None, str]:
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return credentials.credentials, "bearer"

    settings = get_settings()
    cookie_token = request.cookies.get(settings.auth_cookie_name)
    if cookie_token:
        return cookie_token, "cookie"
    return None, "none"


def _enforce_cookie_csrf(request: Request) -> None:
    """Double-submit CSRF check for unsafe requests authenticated by an HttpOnly cookie."""

    settings = get_settings()
    cookie_token = request.cookies.get(settings.csrf_cookie_name)
    header_token = request.headers.get("X-CSRF-Token")
    if (
        not cookie_token
        or not header_token
        or not secrets.compare_digest(cookie_token, header_token)
    ):
        raise CsrfValidationError()


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> User:
    """Resolve the authenticated database user from a Bearer token or auth cookie.

    Roles and permissions are always loaded from PostgreSQL; token role claims are used only
    as a convenience and are never trusted for authorization.
    """

    token, source = _token_from_request(request, credentials)
    if not token:
        raise InvalidTokenError()

    if source == "cookie" and request.method.upper() in _UNSAFE_METHODS:
        _enforce_cookie_csrf(request)

    try:
        claims = decode_access_token(token)
    except TokenError:
        raise InvalidTokenError() from None

    user = db.scalar(
        select(User)
        .where(User.id == claims.user_id)
        .options(selectinload(User.roles))
    )
    if user is None or not user.is_active:
        raise InvalidTokenError()

    # Password changes invalidate older access tokens without requiring a revocation table.
    if user.password_changed_at is not None:
        if int(claims.issued_at.timestamp()) <= int(user.password_changed_at.timestamp()):
            raise InvalidTokenError()

    return user


def require_authenticated_user(user: User = Depends(get_current_user)) -> User:
    """Explicit dependency for endpoints that only require a valid session."""

    return user
