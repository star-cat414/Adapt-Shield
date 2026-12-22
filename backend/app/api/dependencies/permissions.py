"""Reusable authorization dependencies."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.core.exceptions import PermissionDeniedError
from app.core.permissions import Permission, permissions_for_roles
from app.db.session import get_db
from app.models.user import User
from app.services.audit_service import record_audit_safely, safe_client_ip


def require_permissions(*required: Permission) -> Callable[..., User]:
    """Return a dependency that fails closed unless every permission is granted."""

    required_tuple = tuple(required)

    def dependency(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        granted = permissions_for_roles(role.name for role in user.roles)
        if not all(permission in granted for permission in required_tuple):
            record_audit_safely(
                db,
                action="authz.denied",
                resource_type="endpoint",
                user_id=user.id,
                ip_address=safe_client_ip(request),
                details={
                    "required_permissions": [p.value for p in required_tuple],
                    "method": request.method,
                    "path": request.url.path,
                },
            )
            raise PermissionDeniedError()
        return user

    return dependency


def require_roles(*role_names: str) -> Callable[..., User]:
    """Return a dependency requiring at least one of the supplied role names."""

    allowed = {name.strip().lower() for name in role_names if name.strip()}

    def dependency(user: User = Depends(get_current_user)) -> User:
        user_roles = {role.name for role in user.roles}
        if not allowed.intersection(user_roles):
            raise PermissionDeniedError()
        return user

    return dependency
