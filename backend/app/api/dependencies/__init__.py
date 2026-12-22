"""FastAPI dependencies for authentication and authorization."""

from app.api.dependencies.auth import (
    get_current_user,
    require_authenticated_user,
)
from app.api.dependencies.permissions import require_permissions, require_roles

__all__ = [
    "get_current_user",
    "require_authenticated_user",
    "require_permissions",
    "require_roles",
]
