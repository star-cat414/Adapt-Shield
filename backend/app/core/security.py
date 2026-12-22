"""Password hashing, password policy and JWT helpers.

Secrets are read from :class:`app.core.config.Settings`; no secret value is ever written
to logs, API responses or audit records.
"""

from __future__ import annotations

import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import HashVerificationError, UnknownHashError

from app.core.config import get_settings

if TYPE_CHECKING:
    from app.models.user import User

# Argon2id is the pwdlib recommended configuration.
password_hasher = PasswordHash.recommended()

# Used to keep failed-login timing roughly comparable for unknown identifiers. The value
# is generated at process start and never leaves the backend.
_DUMMY_PASSWORD_HASH = password_hasher.hash("air-soc-dummy-password-value")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

_UPPERCASE = re.compile(r"[A-Z]")
_LOWERCASE = re.compile(r"[a-z]")
_DIGIT = re.compile(r"[0-9]")
_SPECIAL = re.compile(r"[^A-Za-z0-9]")


class PasswordPolicyError(ValueError):
    """Raised when a password does not satisfy the project policy."""


class TokenError(Exception):
    """Raised when a JWT is missing required claims or cannot be verified."""


@dataclass(frozen=True, slots=True)
class TokenClaims:
    user_id: uuid.UUID
    username: str
    roles: tuple[str, ...]
    issued_at: datetime
    expires_at: datetime
    token_id: str


def validate_password_strength(password: str) -> str:
    """Validate the Phase 3 password policy and return the password unchanged.

    Raises:
        PasswordPolicyError: with a safe, user-facing explanation.
    """

    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at most {MAX_PASSWORD_LENGTH} characters long."
        )
    if not _UPPERCASE.search(password):
        raise PasswordPolicyError("Password must contain at least one uppercase letter.")
    if not _LOWERCASE.search(password):
        raise PasswordPolicyError("Password must contain at least one lowercase letter.")
    if not _DIGIT.search(password):
        raise PasswordPolicyError("Password must contain at least one number.")
    if not _SPECIAL.search(password):
        raise PasswordPolicyError("Password must contain at least one special character.")
    return password


def hash_password(password: str) -> str:
    """Hash a policy-compliant password with Argon2id."""

    validate_password_strength(password)
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without leaking hash or driver errors."""

    try:
        return password_hasher.verify(password, password_hash)
    except (UnknownHashError, HashVerificationError, ValueError):
        return False


def verify_password_or_dummy(password: str, password_hash: str | None) -> bool:
    """Verify against a real hash or a dummy hash for unknown accounts."""

    candidate_hash = password_hash or _DUMMY_PASSWORD_HASH
    return verify_password(password, candidate_hash)


def generate_csrf_token() -> str:
    """Generate an unpredictable double-submit CSRF token."""

    return secrets.token_urlsafe(32)


def _as_utc(timestamp: int) -> datetime:
    return datetime.fromtimestamp(int(timestamp), tz=UTC)


def create_access_token(
    user: "User",
    *,
    expires_delta: timedelta | None = None,
    issued_at: datetime | None = None,
) -> tuple[str, int]:
    """Create a signed access token.

    Returns:
        A ``(token, expires_in_seconds)`` tuple.
    """

    settings = get_settings()
    now = issued_at or datetime.now(UTC)
    lifetime = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    expires_at = now + lifetime
    role_names = sorted(role.name for role in user.roles)
    payload: dict[str, Any] = {
        "sub": str(user.id),
        "username": user.username,
        "roles": role_names,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "iss": settings.jwt_issuer,
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(
        payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    return token, max(0, int(lifetime.total_seconds()))


def decode_access_token(token: str) -> TokenClaims:
    """Verify signature, expiry, issuer and required claims.

    Raises:
        TokenError: for any malformed, expired or otherwise invalid token.
    """

    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            options={
                "require": ["exp", "iat", "nbf", "sub", "iss", "jti"],
                "verify_exp": True,
                "verify_iat": True,
                "verify_nbf": True,
                "verify_iss": True,
                "verify_signature": True,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("Access token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("Access token is invalid.") from exc

    try:
        user_id = uuid.UUID(str(payload["sub"]))
        username = str(payload["username"])
        roles = tuple(str(role) for role in payload.get("roles", []))
        issued_at = _as_utc(payload["iat"])
        expires_at = _as_utc(payload["exp"])
        token_id = str(payload["jti"])
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError("Access token claims are invalid.") from exc

    return TokenClaims(
        user_id=user_id,
        username=username,
        roles=roles,
        issued_at=issued_at,
        expires_at=expires_at,
        token_id=token_id,
    )
