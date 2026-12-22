"""Authentication and password-change business logic."""

from __future__ import annotations

import logging

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import AppError, AuthenticationError
from app.core.permissions import permissions_for_roles
from app.core.security import (
    create_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_password_or_dummy,
)
from app.models.base import utc_now
from app.models.user import User
from app.schemas.auth import CurrentUser
from app.services.audit_service import record_audit

logger = logging.getLogger("air.auth")


def find_user_by_identifier(session: Session, identifier: str) -> User | None:
    """Find a user by username or email, case-insensitively."""

    normalized = identifier.strip().lower()
    if not normalized:
        return None
    return session.scalar(
        select(User)
        .where(
            or_(
                func.lower(User.username) == normalized,
                func.lower(User.email) == normalized,
            )
        )
        .options(selectinload(User.roles))
    )


def build_current_user(user: User) -> CurrentUser:
    """Build the safe current-user contract, never including a password hash."""

    role_names = sorted(role.name for role in user.roles)
    return CurrentUser(
        id=user.id,
        username=user.username,
        email=user.email,
        is_active=user.is_active,
        roles=user.roles,
        permissions=sorted(
            permission.value for permission in permissions_for_roles(role_names)
        ),
        last_login_at=user.last_login_at,
    )


def authenticate_user(
    session: Session,
    *,
    identifier: str,
    password: str,
    ip_address: str | None,
) -> User:
    """Authenticate a user or raise a generic :class:`AuthenticationError`.

    The same error is returned for unknown accounts, wrong passwords and inactive accounts.
    Timing is equalized with a dummy Argon2 verification for unknown identifiers.
    """

    user = find_user_by_identifier(session, identifier)
    password_ok = verify_password_or_dummy(
        password,
        user.hashed_password if user is not None else None,
    )

    if user is None or not password_ok:
        record_audit(
            session,
            action="auth.login_failed",
            resource_type="auth",
            user_id=user.id if user is not None else None,
            ip_address=ip_address,
            details={"reason": "invalid_credentials"},
        )
        session.commit()
        raise AuthenticationError()

    if not user.is_active:
        record_audit(
            session,
            action="auth.login_failed",
            resource_type="auth",
            user_id=user.id,
            ip_address=ip_address,
            details={"reason": "inactive_account"},
        )
        session.commit()
        raise AuthenticationError()

    user.last_login_at = utc_now()
    record_audit(
        session,
        action="auth.login_succeeded",
        resource_type="auth",
        user_id=user.id,
        ip_address=ip_address,
        details={"method": "password"},
    )
    session.commit()
    return user


def issue_access_token(user: User) -> tuple[str, int]:
    """Issue a signed access token for an already-authenticated user."""

    return create_access_token(user)


def change_password(
    session: Session,
    *,
    user: User,
    current_password: str,
    new_password: str,
    ip_address: str | None,
) -> None:
    """Verify the current password, apply the policy and rotate credential metadata."""

    if not verify_password(current_password, user.hashed_password):
        record_audit(
            session,
            action="auth.password_change_failed",
            resource_type="user",
            user_id=user.id,
            resource_id=user.id,
            ip_address=ip_address,
            details={"reason": "current_password_incorrect"},
        )
        session.commit()
        raise AppError(
            "Current password is incorrect.",
            code="invalid_current_password",
            status_code=400,
        )

    if current_password == new_password:
        raise AppError(
            "The new password must be different from the current password.",
            code="password_reuse_rejected",
            status_code=400,
        )

    validate_password_strength(new_password)
    user.hashed_password = hash_password(new_password)
    user.password_changed_at = utc_now()
    record_audit(
        session,
        action="auth.password_changed",
        resource_type="user",
        user_id=user.id,
        resource_id=user.id,
        ip_address=ip_address,
        details={"sessions_invalidated": True},
    )
    session.commit()
