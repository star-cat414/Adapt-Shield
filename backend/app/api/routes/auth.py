"""Authentication API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies.auth import get_current_user
from app.core.config import get_settings
from app.core.security import generate_csrf_token
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    CurrentUser,
    LoginRequest,
    MessageResponse,
    TokenResponse,
)
from app.services.audit_service import record_audit, safe_client_ip
from app.services.auth_service import (
    authenticate_user,
    build_current_user,
    change_password,
    issue_access_token,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_auth_cookies(response: Response, *, token: str, expires_in: int) -> None:
    settings = get_settings()
    common = {
        "path": "/",
        "max_age": expires_in,
        "secure": settings.auth_cookie_secure,
        "samesite": settings.auth_cookie_samesite,
    }
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=token,
        httponly=True,
        **common,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=generate_csrf_token(),
        httponly=False,
        **common,
    )


def _clear_auth_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        settings.auth_cookie_name,
        path="/",
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
    )
    response.delete_cookie(
        settings.csrf_cookie_name,
        path="/",
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate with username or email",
    description=(
        "Returns a short-lived access token and sets HttpOnly authentication plus "
        "double-submit CSRF cookies. Invalid credentials return the same generic error."
    ),
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    user = authenticate_user(
        db,
        identifier=payload.identifier,
        password=payload.password.get_secret_value(),
        ip_address=safe_client_ip(request),
    )
    token, expires_in = issue_access_token(user)
    _set_auth_cookies(response, token=token, expires_in=expires_in)
    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=build_current_user(user),
    )


@router.get(
    "/me",
    response_model=CurrentUser,
    summary="Return the authenticated user",
)
def me(user: User = Depends(get_current_user)) -> CurrentUser:
    return build_current_user(user)


@router.post(
    "/change-password",
    response_model=MessageResponse,
    summary="Change the authenticated user's password",
    description=(
        "Verifies the current password, applies the Phase 3 password policy and invalidates "
        "all previously issued access tokens for the account."
    ),
)
def change_own_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    change_password(
        db,
        user=user,
        current_password=payload.current_password.get_secret_value(),
        new_password=payload.new_password.get_secret_value(),
        ip_address=safe_client_ip(request),
    )
    _clear_auth_cookies(response)
    return MessageResponse(
        message="Password changed. Sign in again with the new password."
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="End the current session",
    description=(
        "Clears authentication cookies and records the logout. Access tokens are "
        "short-lived; a stolen token cannot be revoked before expiry unless the password "
        "is changed."
    ),
    status_code=status.HTTP_200_OK,
)
def logout(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    record_audit(
        db,
        action="auth.logout",
        resource_type="auth",
        user_id=user.id,
        ip_address=safe_client_ip(request),
    )
    db.commit()
    _clear_auth_cookies(response)
    return MessageResponse(message="Signed out.")
