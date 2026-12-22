"""Tests for password hashing, JWT handling and the permission matrix."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.core.config import get_settings
from app.core.permissions import (
    Permission,
    RoleName,
    has_permissions,
    permissions_for_roles,
)
from app.core.security import (
    PasswordPolicyError,
    TokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.models.role import Role
from app.models.user import User

STRONG_PASSWORD = "Str0ng!Password#2026"


def _make_user(*role_names: str) -> User:
    user = User(
        id=uuid.uuid4(),
        username="hash-test",
        email="hash-test@example.test",
        hashed_password=hash_password(STRONG_PASSWORD),
        is_active=True,
    )
    user.roles = [
        Role(id=uuid.uuid4(), name=name, description=None) for name in role_names
    ]
    return user


def test_password_hash_is_argon2id_and_verifies() -> None:
    digest = hash_password(STRONG_PASSWORD)

    assert digest.startswith("$argon2id$")
    assert STRONG_PASSWORD not in digest
    assert verify_password(STRONG_PASSWORD, digest) is True
    assert verify_password("Wrong!Password#2026", digest) is False


@pytest.mark.parametrize(
    "password",
    [
        "Short1!",
        "alllowercase1!",
        "ALLUPPERCASE1!",
        "NoNumbers!!!!",
        "NoSpecial12345",
    ],
)
def test_password_policy_rejects_weak_passwords(password: str) -> None:
    with pytest.raises(PasswordPolicyError):
        validate_password_strength(password)


def test_password_policy_accepts_compliant_password() -> None:
    assert validate_password_strength(STRONG_PASSWORD) == STRONG_PASSWORD


def test_access_token_round_trip_and_tampering() -> None:
    user = _make_user(RoleName.ANALYST)
    token, expires_in = create_access_token(user)

    claims = decode_access_token(token)
    assert claims.user_id == user.id
    assert claims.username == user.username
    assert expires_in >= 60
    assert set(claims.roles) == {RoleName.ANALYST}

    with pytest.raises(TokenError):
        decode_access_token(token[:-2] + ("aa" if token[-2:] != "aa" else "bb"))


def test_expired_token_is_rejected() -> None:
    user = _make_user(RoleName.ADMINISTRATOR)
    token, _ = create_access_token(
        user,
        issued_at=datetime.now(UTC) - timedelta(hours=2),
        expires_delta=timedelta(minutes=1),
    )

    with pytest.raises(TokenError):
        decode_access_token(token)


def test_token_signed_with_another_secret_is_rejected() -> None:
    settings = get_settings()
    user = _make_user(RoleName.ANALYST)
    forged = jwt.encode(
        {
            "sub": str(user.id),
            "username": user.username,
            "roles": ["administrator"],
            "iat": int(datetime.now(UTC).timestamp()),
            "nbf": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
            "iss": settings.jwt_issuer,
            "jti": uuid.uuid4().hex,
        },
        "attacker-controlled-secret-that-is-long-enough",
        algorithm="HS256",
    )

    with pytest.raises(TokenError):
        decode_access_token(forged)


def test_permission_matrix_is_least_privilege() -> None:
    admin = permissions_for_roles([RoleName.ADMINISTRATOR])
    analyst = permissions_for_roles([RoleName.ANALYST])
    operator = permissions_for_roles([RoleName.OPERATOR])
    viewer = permissions_for_roles([RoleName.VIEWER])

    assert admin == frozenset(Permission)
    assert Permission.USERS_CREATE not in analyst
    assert Permission.USERS_ASSIGN_ROLES not in analyst
    assert Permission.FIREWALL_EXECUTE not in analyst
    assert Permission.FIREWALL_READ in analyst
    assert Permission.FIREWALL_EXECUTE in operator
    assert Permission.POLICIES_MANAGE not in operator
    assert Permission.FIREWALL_EXECUTE not in viewer
    assert has_permissions([RoleName.OPERATOR], [Permission.FIREWALL_EXECUTE])
    assert not has_permissions([RoleName.ANALYST], [Permission.FIREWALL_EXECUTE])


def test_unknown_roles_fail_closed() -> None:
    assert permissions_for_roles(["not-a-real-role"]) == frozenset()
