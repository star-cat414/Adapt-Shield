"""User-management business rules.

Only the administrator role can reach these operations. The service enforces the safety
rules that must not depend on the caller remembering them: case-insensitive uniqueness,
role validation, self-lockout prevention and last-active-administrator protection.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import BusinessRuleError, ConflictError, NotFoundError
from app.core.permissions import RoleName
from app.core.security import hash_password
from app.models.role import Role
from app.models.user import User
from app.schemas.user import UserAdminCreate, UserAdminUpdate
from app.services.audit_service import record_audit

logger = logging.getLogger("air.users")


def list_users(session: Session, *, limit: int, offset: int) -> list[User]:
    return list(
        session.scalars(
            select(User)
            .options(selectinload(User.roles))
            .order_by(User.username.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )


def get_user(session: Session, user_id: uuid.UUID) -> User:
    user = session.scalar(
        select(User)
        .where(User.id == user_id)
        .options(selectinload(User.roles))
    )
    if user is None:
        raise NotFoundError("User not found.")
    return user


def _find_duplicate(
    session: Session,
    *,
    username: str | None,
    email: str | None,
    exclude_user_id: uuid.UUID | None = None,
) -> bool:
    conditions = []
    if username:
        conditions.append(func.lower(User.username) == username.strip().lower())
    if email:
        conditions.append(func.lower(User.email) == email.strip().lower())
    if not conditions:
        return False

    query = select(User.id).where(or_(*conditions))
    if exclude_user_id is not None:
        query = query.where(User.id != exclude_user_id)
    return session.scalar(query.limit(1)) is not None


def _ensure_unique(
    session: Session,
    *,
    username: str | None,
    email: str | None,
    exclude_user_id: uuid.UUID | None = None,
) -> None:
    if _find_duplicate(
        session,
        username=username,
        email=email,
        exclude_user_id=exclude_user_id,
    ):
        raise ConflictError(
            "A user with that username or email already exists.",
            code="duplicate_user",
        )


def _resolve_roles(session: Session, role_names: list[str]) -> list[Role]:
    normalized = sorted({name.strip().lower() for name in role_names if name.strip()})
    if not normalized:
        return []

    roles = list(session.scalars(select(Role).where(Role.name.in_(normalized))).all())
    found = {role.name for role in roles}
    missing = [name for name in normalized if name not in found]
    if missing:
        raise BusinessRuleError(
            "Unknown role name(s): " + ", ".join(missing),
            code="unknown_role",
        )
    return roles


def _is_administrator(user: User) -> bool:
    return any(role.name == RoleName.ADMINISTRATOR for role in user.roles)


def _count_other_active_administrators(
    session: Session,
    *,
    exclude_user_id: uuid.UUID,
) -> int:
    count = session.scalar(
        select(func.count(User.id))
        .join(User.roles)
        .where(
            Role.name == RoleName.ADMINISTRATOR,
            User.is_active.is_(True),
            User.id != exclude_user_id,
        )
    )
    return int(count or 0)


def create_user(
    session: Session,
    *,
    data: UserAdminCreate,
    actor: User,
    ip_address: str | None,
) -> User:
    email = str(data.email).strip().lower()
    _ensure_unique(session, username=data.username, email=email)
    roles = _resolve_roles(session, data.roles)

    user = User(
        username=data.username,
        email=email,
        hashed_password=hash_password(data.password.get_secret_value()),
        is_active=data.is_active,
    )
    user.roles = roles
    session.add(user)

    try:
        session.flush()
        record_audit(
            session,
            action="user.created",
            resource_type="user",
            user_id=actor.id,
            resource_id=user.id,
            ip_address=ip_address,
            details={
                "roles": sorted(role.name for role in roles),
                "is_active": data.is_active,
            },
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError(
            "A user with that username or email already exists.",
            code="duplicate_user",
        ) from exc

    session.refresh(user)
    return user


def update_user(
    session: Session,
    *,
    target: User,
    data: UserAdminUpdate,
    actor: User,
    ip_address: str | None,
) -> User:
    changed: list[str] = []

    if data.username is not None and data.username != target.username:
        _ensure_unique(
            session,
            username=data.username,
            email=None,
            exclude_user_id=target.id,
        )
        target.username = data.username
        changed.append("username")

    if data.email is not None:
        email = str(data.email).strip().lower()
        if email != target.email:
            _ensure_unique(
                session,
                username=None,
                email=email,
                exclude_user_id=target.id,
            )
            target.email = email
            changed.append("email")

    if not changed:
        return target

    try:
        record_audit(
            session,
            action="user.updated",
            resource_type="user",
            user_id=actor.id,
            resource_id=target.id,
            ip_address=ip_address,
            details={"changed_fields": changed},
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError(
            "A user with that username or email already exists.",
            code="duplicate_user",
        ) from exc

    session.refresh(target)
    return target


def set_user_status(
    session: Session,
    *,
    target: User,
    is_active: bool,
    actor: User,
    ip_address: str | None,
) -> User:
    if target.is_active == is_active:
        return target

    if not is_active:
        if target.id == actor.id:
            raise ConflictError(
                "Administrators cannot deactivate their own account.",
                code="self_deactivation_blocked",
            )
        if _is_administrator(target) and _count_other_active_administrators(
            session, exclude_user_id=target.id
        ) == 0:
            raise ConflictError(
                "At least one active administrator must remain.",
                code="last_admin_protected",
            )

    target.is_active = is_active
    record_audit(
        session,
        action="user.status_changed",
        resource_type="user",
        user_id=actor.id,
        resource_id=target.id,
        ip_address=ip_address,
        details={"is_active": is_active},
    )
    session.commit()
    session.refresh(target)
    return target


def set_user_roles(
    session: Session,
    *,
    target: User,
    role_names: list[str],
    actor: User,
    ip_address: str | None,
) -> User:
    if target.id == actor.id:
        raise ConflictError(
            "Administrators cannot change their own roles.",
            code="self_role_change_blocked",
        )

    roles = _resolve_roles(session, role_names)
    new_role_names = {role.name for role in roles}
    removing_admin = (
        _is_administrator(target)
        and RoleName.ADMINISTRATOR not in new_role_names
        and target.is_active
    )
    if removing_admin and _count_other_active_administrators(
        session, exclude_user_id=target.id
    ) == 0:
        raise ConflictError(
            "At least one active administrator must remain.",
            code="last_admin_protected",
        )

    target.roles = roles
    record_audit(
        session,
        action="user.roles_changed",
        resource_type="user",
        user_id=actor.id,
        resource_id=target.id,
        ip_address=ip_address,
        details={"roles": sorted(new_role_names)},
    )
    session.commit()
    session.refresh(target)
    return target
