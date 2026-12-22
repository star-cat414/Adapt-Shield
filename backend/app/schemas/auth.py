"""Authentication request/response contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field, SecretStr, field_validator

from app.core.security import PasswordPolicyError, validate_password_strength
from app.schemas.base import InputModel, ORMModel
from app.schemas.role import RoleRead


class LoginRequest(InputModel):
    """Username or email plus password.

    The field name is deliberately generic so the API never reveals which identifier
    format exists for a given account.
    """

    identifier: str = Field(
        min_length=1,
        max_length=320,
        description="Username or email address.",
    )
    password: SecretStr = Field(
        min_length=1,
        max_length=128,
        description="Account password.",
    )

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Username or email is required.")
        return value


class ChangePasswordRequest(InputModel):
    current_password: SecretStr = Field(min_length=1, max_length=128)
    new_password: SecretStr = Field(min_length=1, max_length=128)

    @field_validator("new_password")
    @classmethod
    def enforce_password_policy(cls, value: SecretStr) -> SecretStr:
        try:
            validate_password_strength(value.get_secret_value())
        except PasswordPolicyError as exc:
            raise ValueError(str(exc)) from exc
        return value


class CurrentUser(ORMModel):
    id: UUID
    username: str
    email: str
    is_active: bool
    roles: list[RoleRead] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    last_login_at: datetime | None = None


class TokenResponse(InputModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(ge=1)
    user: CurrentUser


class MessageResponse(InputModel):
    message: str
