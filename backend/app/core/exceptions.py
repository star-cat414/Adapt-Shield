"""Consistent API error handling."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("air.errors")


class AppError(Exception):
    """Base class for expected application errors that are safe to expose."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "application_error",
        status_code: int = 400,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details
        self.headers = headers


class AuthenticationError(AppError):
    """Generic authentication failure; never reveals whether an account exists."""

    def __init__(self) -> None:
        super().__init__(
            "Invalid credentials.",
            code="authentication_failed",
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )


class InvalidTokenError(AuthenticationError):
    """A missing, malformed, expired or no-longer-valid access token."""

    def __init__(self) -> None:
        super().__init__()
        self.message = "Authentication is required or the access token is invalid."
        self.code = "invalid_token"


class PermissionDeniedError(AppError):
    """The authenticated user lacks the permission required for this operation."""

    def __init__(self, *, details: Any = None) -> None:
        super().__init__(
            "You do not have permission to perform this action.",
            code="permission_denied",
            status_code=403,
            details=details,
        )


class CsrfValidationError(AppError):
    """A cookie-authenticated unsafe request did not include a valid CSRF token."""

    def __init__(self) -> None:
        super().__init__(
            "CSRF validation failed.",
            code="csrf_validation_failed",
            status_code=403,
        )


class ConflictError(AppError):
    """The request conflicts with current resource state."""

    def __init__(self, message: str, *, code: str = "conflict") -> None:
        super().__init__(message, code=code, status_code=409)


class NotFoundError(AppError):
    """A requested resource does not exist."""

    def __init__(self, message: str = "Resource not found.") -> None:
        super().__init__(message, code="not_found", status_code=404)


class BusinessRuleError(AppError):
    """A request is well-formed but violates a domain safety rule."""

    def __init__(self, message: str, *, code: str = "business_rule_violation") -> None:
        super().__init__(message, code=code, status_code=422)


class DatabaseUnavailableError(AppError):
    """Raised when PostgreSQL cannot serve a health probe.

    The message is deliberately generic; connection strings and driver errors stay in
    server-side logs only.
    """

    def __init__(self) -> None:
        super().__init__(
            "Database is unavailable.",
            code="database_unavailable",
            status_code=503,
        )


def _error_body(
    *,
    code: str,
    message: str,
    request: Request,
    details: Any = None,
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details,
            "request_id": getattr(request.state, "request_id", None),
        }
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Register handlers that return the shared error envelope."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(
                code=exc.code,
                message=exc.message,
                details=exc.details,
                request=request,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=_error_body(
                code="validation_error",
                message="Request validation failed.",
                details=jsonable_encoder(exc.errors()),
                request=request,
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        message = exc.detail if isinstance(exc.detail, str) else "HTTP error."
        details = None if isinstance(exc.detail, str) else exc.detail
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_body(
                code="http_error",
                message=message,
                details=details,
                request=request,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(
        request: Request, exc: Exception
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        logger.exception(
            "Unhandled exception (request_id=%s, path=%s)",
            request_id,
            request.url.path,
        )
        return JSONResponse(
            status_code=500,
            content=_error_body(
                code="internal_error",
                message="An unexpected error occurred.",
                request=request,
            ),
        )
