"""System health checks."""

import logging
import time
from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import DatabaseUnavailableError
from app.db.session import engine
from app.schemas.database_health import DatabaseHealthResponse
from app.schemas.health import ComponentHealth, HealthResponse

logger = logging.getLogger("air.health")
_STARTED_AT = time.monotonic()


def check_database() -> ComponentHealth:
    """Run a fast, read-only database probe without exposing error details."""

    started = time.perf_counter()
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError) as exc:
        latency_ms = (time.perf_counter() - started) * 1000
        logger.warning(
            "Database health check failed: %s (latency=%.1f ms)",
            exc.__class__.__name__,
            latency_ms,
        )
        return ComponentHealth(
            status="unavailable",
            latency_ms=round(latency_ms, 2),
            detail="Database connection unavailable. Check the backend database configuration.",
        )

    latency_ms = (time.perf_counter() - started) * 1000
    return ComponentHealth(status="ok", latency_ms=round(latency_ms, 2))


def check_database_health(session: Session) -> DatabaseHealthResponse:
    """Report connectivity and the active database name for the database-health API.

    Only the database name is returned. The connection URL, user and password never leave
    the server process.
    """

    try:
        database_name = session.execute(text("SELECT current_database()")).scalar_one()
    except (SQLAlchemyError, OSError) as exc:
        logger.warning(
            "Database health endpoint probe failed: %s",
            exc.__class__.__name__,
        )
        raise DatabaseUnavailableError() from exc

    return DatabaseHealthResponse(status="connected", database=str(database_name))


def build_system_health() -> HealthResponse:
    settings = get_settings()
    database = check_database()
    components = {
        "api": ComponentHealth(status="ok", latency_ms=0.0),
        "database": database,
    }
    overall = "ok" if all(item.status == "ok" for item in components.values()) else "degraded"

    return HealthResponse(
        status=overall,
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        timestamp=datetime.now(UTC),
        uptime_seconds=round(time.monotonic() - _STARTED_AT, 2),
        components=components,
    )
