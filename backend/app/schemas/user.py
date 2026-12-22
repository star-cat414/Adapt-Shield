"""User request/response contracts.

Read models never expose password hashes. Write models accept a plaintext password only at
the boundary where it is immediately hashed; it is never stored or logged.
"""

from datetime import datetime
from uuid import UUID

from pydantic import EmailStr, Field, SecretStr, field_validator

from app.core.security import PasswordPolicyError, validate_password_strength
from app.schemas.base import InputModel, ORMModel
from app.schemas.role import RoleRead

USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"


def _enforce_password_policy(value: SecretStr) -> SecretStr:
    try:
        validate_password_strength(value.get_secret_value())
    except PasswordPolicyError as exc:
        raise ValueError(str(exc)) from exc
    return value


class UserCreate(InputModel):
    """Legacy hash-based contract retained for internal callers.

    The HTTP API accepts :class:`UserAdminCreate` instead, which takes a plaintext password
    and applies the Phase 3 policy before hashing.
    """

    username: str = Field(
        min_length=3,
        max_length=64,
        pattern=USERNAME_PATTERN,
    )
    email: EmailStr
    hashed_password: str = Field(min_length=8, max_length=255)
    is_active: bool = True


class UserAdminCreate(InputModel):
    username: str = Field(
        min_length=3,
        max_length=64,
        pattern=USERNAME_PATTERN,
    )
    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    is_active: bool = True
    roles: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("username")
    @classmethod
    def strip_username(cls, value: str) -> str:
        return value.strip()

    @field_validator("password")
    @classmethod
    def enforce_password_policy(cls, value: SecretStr) -> SecretStr:
        return _enforce_password_policy(value)

    @field_validator("roles")
    @classmethod
    def validate_role_names(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for role in value:
            role = role.strip().lower()
            if not role:
                continue
            if not role.replace("-", "").replace("_", "").isalnum():
                raise ValueError("Role names may contain only lowercase letters, digits, - and _.")
            if role not in normalized:
                normalized.append(role)
        return normalized


class UserAdminUpdate(InputModel):
    username: str | None = Field(
        default=None,
        min_length=3,
        max_length=64,
        pattern=USERNAME_PATTERN,
    )
    email: EmailStr | None = None

    @field_validator("username")
    @classmethod
    def strip_optional_username(cls, value: str | None) -> str | None:
        return value.strip() if value is not None else None


class UserStatusUpdate(InputModel):
    is_active: bool


class UserRolesUpdate(InputModel):
    role_names: list[str] = Field(min_length=1, max_length=10)

    @field_validator("role_names")
    @classmethod
    def validate_role_names(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for role in value:
            role = role.strip().lower()
            if not role:
                continue
            if not role.replace("-", "").replace("_", "").isalnum():
                raise ValueError("Role names may contain only lowercase letters, digits, - and _.")
            if role not in normalized:
                normalized.append(role)
        if not normalized:
            raise ValueError("At least one role is required.")
        return normalized


class UserRead(ORMModel):
    id: UUID
    username: str
    email: EmailStr
    is_active: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None = None
    roles: list[RoleRead] = Field(default_factory=list)
