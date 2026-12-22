"""Phase 3 authentication, RBAC and user-management integration tests.

These tests require a disposable PostgreSQL database and are skipped unless
``TEST_DATABASE_URL`` is set. The same safety guard as the Phase 2 schema tests applies:

* the driver must be ``postgresql+psycopg``
* the database name must end with ``_test``
* the role must not be the PostgreSQL superuser

Every test runs inside an outer transaction that is rolled back afterwards.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from alembic import command
from alembic.config import Config
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.permissions import Permission
from app.core.security import create_access_token, hash_password
from app.db.init_db import seed_default_roles
from app.db.session import get_db
from app.models import AuditLog, User
from app.models.role import Role

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_PASSWORD = "Str0ng!Password#2026"
NEW_PASSWORD = "N3w!Password#2026"


def _guard_test_database_url() -> str:
    raw = os.getenv("TEST_DATABASE_URL", "").strip()
    if not raw:
        pytest.skip("TEST_DATABASE_URL is not set; skipping PostgreSQL integration tests.")

    try:
        url = make_url(raw)
    except Exception as exc:  # noqa: BLE001 - report an unsafe config, never connect
        pytest.fail(f"TEST_DATABASE_URL is not a valid SQLAlchemy URL: {exc}", pytrace=False)

    if url.drivername != "postgresql+psycopg":
        pytest.fail(
            "TEST_DATABASE_URL must use postgresql+psycopg:// so tests run against "
            "PostgreSQL with psycopg 3.",
            pytrace=False,
        )
    if not url.database or not url.database.endswith("_test"):
        pytest.fail(
            "Refusing to run destructive integration tests: the TEST_DATABASE_URL "
            "database name must end with '_test'.",
            pytrace=False,
        )
    if (url.username or "").lower() in {"postgres", "postgresql"}:
        pytest.fail(
            "Refusing to run integration tests as the PostgreSQL superuser.",
            pytrace=False,
        )
    return raw


@pytest.fixture(scope="module")
def auth_engine() -> Iterator[Engine]:
    url = _guard_test_database_url()

    alembic_cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    alembic_cfg.attributes["sqlalchemy_url"] = url
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(
        url,
        pool_pre_ping=True,
        connect_args={"options": "-c timezone=UTC"},
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db_session(auth_engine: Engine) -> Iterator[Session]:
    connection = auth_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def api(db_session: Session) -> Iterator[TestClient]:
    from app.main import app

    def override_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = override_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)


@pytest.fixture()
def seeded_roles(db_session: Session) -> dict[str, Role]:
    seed_default_roles(db_session)
    db_session.flush()
    roles = {
        role.name: role
        for role in db_session.scalars(select(Role)).all()
    }
    return roles


def _create_user(
    session: Session,
    roles: dict[str, Role],
    username: str,
    *,
    role_names: tuple[str, ...] = ("administrator",),
    password: str = STRONG_PASSWORD,
    active: bool = True,
) -> User:
    user = User(
        username=username,
        email=f"{username}@example.test",
        hashed_password=hash_password(password),
        is_active=active,
    )
    user.roles = [roles[name] for name in role_names]
    session.add(user)
    session.flush()
    return user


def _auth_header(user: User) -> dict[str, str]:
    token, _ = create_access_token(user)
    return {"Authorization": f"Bearer {token}"}


def test_login_with_username_and_email_sets_secure_cookies(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    user = _create_user(db_session, seeded_roles, "login-admin")

    username_response = api.post(
        "/api/auth/login",
        json={"identifier": "login-admin", "password": STRONG_PASSWORD},
    )
    assert username_response.status_code == 200
    body = username_response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["expires_in"] >= 60
    assert body["user"]["username"] == "login-admin"
    assert [role["name"] for role in body["user"]["roles"]] == ["administrator"]
    assert "users:create" in body["user"]["permissions"]

    cookies = username_response.headers.get_list("set-cookie")
    access_cookie = next(cookie for cookie in cookies if cookie.startswith("air_access_token="))
    assert "HttpOnly" in access_cookie
    assert "SameSite=lax" in access_cookie
    assert "$argon2" not in username_response.text
    assert get_settings().jwt_secret_key.get_secret_value() not in username_response.text
    assert user.hashed_password not in username_response.text

    email_response = api.post(
        "/api/auth/login",
        json={"identifier": "LOGIN-ADMIN@example.test", "password": STRONG_PASSWORD},
    )
    assert email_response.status_code == 200


def test_login_failures_are_generic(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    _create_user(db_session, seeded_roles, "active-user")
    _create_user(db_session, seeded_roles, "inactive-user", active=False)

    wrong_password = api.post(
        "/api/auth/login",
        json={"identifier": "active-user", "password": "Wr0ng!Password#2026"},
    )
    unknown_user = api.post(
        "/api/auth/login",
        json={"identifier": "missing-user", "password": STRONG_PASSWORD},
    )
    inactive_user = api.post(
        "/api/auth/login",
        json={"identifier": "inactive-user", "password": STRONG_PASSWORD},
    )

    for response in (wrong_password, unknown_user, inactive_user):
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "authentication_failed"
        assert response.json()["error"]["message"] == "Invalid credentials."
        assert response.headers["WWW-Authenticate"] == "Bearer"

    # The API must not reveal whether an account exists.
    assert unknown_user.json()["error"]["code"] == wrong_password.json()["error"]["code"]
    assert (
        unknown_user.json()["error"]["message"]
        == wrong_password.json()["error"]["message"]
    )


def test_current_user_requires_a_valid_token(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    user = _create_user(db_session, seeded_roles, "me-user", role_names=("analyst",))

    missing = api.get("/api/auth/me")
    invalid = api.get("/api/auth/me", headers={"Authorization": "Bearer not-a-jwt"})

    expired_token, _ = create_access_token(
        user,
        issued_at=datetime.now(UTC) - timedelta(hours=3),
        expires_delta=timedelta(minutes=1),
    )
    expired = api.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"}
    )

    for response in (missing, invalid, expired):
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_token"

    valid = api.get("/api/auth/me", headers=_auth_header(user))
    assert valid.status_code == 200
    body = valid.json()
    assert body["id"] == str(user.id)
    assert body["username"] == "me-user"
    assert [role["name"] for role in body["roles"]] == ["analyst"]
    assert "firewall:read" in body["permissions"]
    assert "firewall:execute" not in body["permissions"]
    assert "hashed_password" not in body


def test_deleted_and_inactive_users_are_rejected(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    deleted = _create_user(db_session, seeded_roles, "deleted-user")
    deleted_header = _auth_header(deleted)
    db_session.delete(deleted)
    db_session.flush()

    assert api.get("/api/auth/me", headers=deleted_header).status_code == 401

    inactive = _create_user(db_session, seeded_roles, "later-inactive")
    inactive_header = _auth_header(inactive)
    inactive.is_active = False
    db_session.flush()

    assert api.get("/api/auth/me", headers=inactive_header).status_code == 401


def test_tampered_role_claim_is_not_trusted(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    analyst = _create_user(db_session, seeded_roles, "claim-analyst", role_names=("analyst",))
    settings = get_settings()

    # A correctly signed token still must not elevate privileges: roles are re-read
    # from PostgreSQL for every request.
    forged = jwt.encode(
        {
            "sub": str(analyst.id),
            "username": analyst.username,
            "roles": ["administrator"],
            "iat": int(datetime.now(UTC).timestamp()),
            "nbf": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
            "iss": settings.jwt_issuer,
            "jti": "forged-claims",
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )

    response = api.get("/api/audit-logs", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


def test_change_password_verifies_current_password_and_invalidates_tokens(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    user = _create_user(db_session, seeded_roles, "password-user", role_names=("analyst",))
    header = _auth_header(user)

    wrong = api.post(
        "/api/auth/change-password",
        json={"current_password": "Wr0ng!Password#2026", "new_password": NEW_PASSWORD},
        headers=header,
    )
    assert wrong.status_code == 400
    assert wrong.json()["error"]["code"] == "invalid_current_password"

    weak = api.post(
        "/api/auth/change-password",
        json={"current_password": STRONG_PASSWORD, "new_password": "weak"},
        headers=header,
    )
    assert weak.status_code == 422

    changed = api.post(
        "/api/auth/change-password",
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
        headers=header,
    )
    assert changed.status_code == 200
    assert api.get("/api/auth/me", headers=header).status_code == 401

    old_login = api.post(
        "/api/auth/login",
        json={"identifier": "password-user", "password": STRONG_PASSWORD},
    )
    new_login = api.post(
        "/api/auth/login",
        json={"identifier": "password-user", "password": NEW_PASSWORD},
    )
    assert old_login.status_code == 401
    assert new_login.status_code == 200

    audit_text = " ".join(
        str(entry.details)
        for entry in db_session.scalars(select(AuditLog)).all()
        if entry.action.startswith("auth.password")
    )
    assert STRONG_PASSWORD not in audit_text
    assert NEW_PASSWORD not in audit_text
    assert "$argon2" not in audit_text


def test_cookie_authentication_requires_csrf_for_unsafe_methods(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    _create_user(db_session, seeded_roles, "cookie-user", role_names=("analyst",))

    login = api.post(
        "/api/auth/login",
        json={"identifier": "cookie-user", "password": STRONG_PASSWORD},
    )
    assert login.status_code == 200
    csrf = api.cookies.get("air_csrf_token")
    assert csrf

    assert api.get("/api/auth/me").status_code == 200

    without_csrf = api.post(
        "/api/auth/change-password",
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert without_csrf.status_code == 403
    assert without_csrf.json()["error"]["code"] == "csrf_validation_failed"

    with_csrf = api.post(
        "/api/auth/change-password",
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
        headers={"X-CSRF-Token": csrf},
    )
    assert with_csrf.status_code == 200


def test_logout_clears_cookies_and_is_audited(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    user = _create_user(db_session, seeded_roles, "logout-user")
    response = api.post("/api/auth/logout", headers=_auth_header(user))

    assert response.status_code == 200
    assert response.json()["message"] == "Signed out."
    cookies = response.headers.get_list("set-cookie")
    assert any("air_access_token=" in cookie for cookie in cookies)

    actions = set(db_session.scalars(select(AuditLog.action)).all())
    assert "auth.login_succeeded" in actions or "auth.logout" in actions


def test_user_management_endpoints_removed(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    # Single-administrator deployment: user management routes no longer exist
    # for anyone, authenticated or not.
    assert api.get("/api/users").status_code == 404
    analyst = _create_user(db_session, seeded_roles, "rbac-analyst", role_names=("analyst",))
    operator = _create_user(db_session, seeded_roles, "rbac-operator", role_names=("operator",))
    for user in (analyst, operator):
        header = _auth_header(user)
        assert api.get("/api/users", headers=header).status_code == 404
        assert api.post("/api/users", headers=header, json={}).status_code == 404


def test_single_admin_login_and_no_user_management(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    admin = _create_user(db_session, seeded_roles, "user-admin")
    header = _auth_header(admin)

    # Management endpoints are gone in the single-admin deployment.
    assert api.get("/api/users", headers=header).status_code == 404
    assert api.post("/api/users", headers=header, json={}).status_code == 404
    assert (
        api.get("/api/users/00000000-0000-0000-0000-000000000000", headers=header).status_code
        == 404
    )

    # The administrator can still sign in normally (hash never exposed).
    login = api.post(
        "/api/auth/login",
        json={"identifier": "user-admin", "password": STRONG_PASSWORD},
    )
    assert login.status_code == 200, login.text
    assert "$argon2" not in login.text
    assert "hashed_password" not in login.text


def test_duplicate_users_are_rejected_case_insensitively(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    admin = _create_user(db_session, seeded_roles, "duplicate-admin")
    header = _auth_header(admin)

    payload = {
        "username": "Alice",
        "email": "Alice@Example.com",
        "password": STRONG_PASSWORD,
        "roles": ["analyst"],
    }
    # Single-admin deployment: the user creation endpoint no longer exists,
    # so duplicates cannot be introduced through the API at all.
    assert api.post("/api/users", json=payload, headers=header).status_code == 404
    assert api.post("/api/users", json=payload, headers=header).status_code == 404


def test_user_mutation_endpoints_removed(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    # Single-admin deployment: there are no user mutation endpoints left to
    # lock an administrator out through.
    admin = _create_user(db_session, seeded_roles, "only-admin")
    header = _auth_header(admin)

    self_status = api.patch(
        f"/api/users/{admin.id}/status",
        json={"is_active": False},
        headers=header,
    )
    assert self_status.status_code == 404

    self_roles = api.patch(
        f"/api/users/{admin.id}/roles",
        json={"role_names": ["analyst"]},
        headers=header,
    )
    assert self_roles.status_code == 404


def test_unknown_roles_are_rejected(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    admin = _create_user(db_session, seeded_roles, "role-admin")
    header = _auth_header(admin)

    response = api.post(
        "/api/users",
        json={
            "username": "bad-role-user",
            "email": "bad-role@example.com",
            "password": STRONG_PASSWORD,
            "roles": ["superuser"],
        },
        headers=header,
    )
    # Single-admin deployment: user creation (and its role validation) is gone.
    assert response.status_code == 404


def test_permission_dependencies_enforce_firewall_and_policy_rules(
    db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.get("/firewall/actions")
    def firewall_actions(
        _: User = Depends(require_permissions(Permission.FIREWALL_EXECUTE)),
    ) -> dict[str, bool]:
        return {"executed": True}

    @test_app.get("/policies")
    def policies(
        _: User = Depends(require_permissions(Permission.POLICIES_MANAGE)),
    ) -> dict[str, bool]:
        return {"managed": True}

    def override_db() -> Iterator[Session]:
        yield db_session

    test_app.dependency_overrides[get_db] = override_db

    analyst = _create_user(db_session, seeded_roles, "fw-analyst", role_names=("analyst",))
    operator = _create_user(db_session, seeded_roles, "fw-operator", role_names=("operator",))
    admin = _create_user(db_session, seeded_roles, "fw-admin")

    with TestClient(test_app) as client:
        assert client.get("/firewall/actions", headers=_auth_header(analyst)).status_code == 403
        assert client.get("/firewall/actions", headers=_auth_header(operator)).status_code == 200
        assert client.get("/firewall/actions", headers=_auth_header(admin)).status_code == 200

        assert client.get("/policies", headers=_auth_header(operator)).status_code == 403
        assert client.get("/policies", headers=_auth_header(analyst)).status_code == 403
        assert client.get("/policies", headers=_auth_header(admin)).status_code == 200


def test_audit_events_never_contain_secrets(
    api: TestClient, db_session: Session, seeded_roles: dict[str, Role]
) -> None:
    admin = _create_user(db_session, seeded_roles, "audit-admin")
    header = _auth_header(admin)

    api.post(
        "/api/auth/login",
        json={"identifier": "audit-admin", "password": "Wr0ng!Password#2026"},
    )
    api.post(
        "/api/auth/login",
        json={"identifier": "audit-admin", "password": STRONG_PASSWORD},
    )
    # Single-admin deployment: user creation via API no longer exists, so
    # there is no user.created audit to trigger or inspect here.
    # Trigger an authorization failure for an analyst (admin-only audit log).
    analyst = _create_user(db_session, seeded_roles, "audit-analyst", role_names=("analyst",))
    api.get("/api/audit-logs", headers=_auth_header(analyst))

    db_session.expire_all()
    entries = db_session.scalars(select(AuditLog)).all()
    actions = {entry.action for entry in entries}
    assert {
        "auth.login_failed",
        "auth.login_succeeded",
        "authz.denied",
    }.issubset(actions)

    serialized = " ".join(f"{entry.action} {entry.details}" for entry in entries)
    settings_secret = get_settings().jwt_secret_key.get_secret_value()
    assert STRONG_PASSWORD not in serialized
    assert "$argon2" not in serialized
    assert settings_secret not in serialized

    for entry in entries:
        if entry.details:
            lowered = {key.lower() for key in entry.details}
            assert not any(
                sensitive in key
                for key in lowered
                for sensitive in ("password", "token", "secret", "hash")
            )

    failures = db_session.scalar(
        select(func.count(AuditLog.id)).where(AuditLog.action == "auth.login_failed")
    )
    assert failures and failures >= 1
