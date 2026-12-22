"""FastAPI application entry point."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.db.init_db import ensure_single_admin
from app.db.session import SessionLocal
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import RequestContextMiddleware
from app.api.routes.realtime import router as realtime_router
from app.services.latency_service import start_latency_worker, stop_latency_worker
from app.services.realtime_hub import hub
from app.services.security_testing.service import queue_payloads
from app.services.wazuh_scheduler import start_scheduler, stop_scheduler

logger = logging.getLogger("air.app")

API_DESCRIPTION = """
Central control-plane API for the Automated Incident Response System.

**Phase 9 scope:** the Phase 8 control plane plus the automated incident response engine —
policy decisions applied under explicit response modes (DRY_RUN by default, APPROVAL_REQUIRED,
or administrator-enabled AUTO_BLOCK), verified execution through the restricted Ubuntu helper,
temporary blocks with automatic verified expiration/unblock, and complete audit history.
The system always starts in DRY_RUN and AUTO_BLOCK is never enabled automatically.
"""

OPENAPI_TAGS = [
    {
        "name": "system",
        "description": "Control-plane health and system status.",
    },
    {
        "name": "auth",
        "description": "Login, current user and password management.",
    },
    {
        "name": "wazuh",
        "description": (
            "Authenticated read-only Wazuh Manager and Indexer monitoring, alert search "
            "and controlled alert synchronization."
        ),
    },
    {
        "name": "alerts",
        "description": (
            "Locally stored normalized alerts, filtering, manual ingestion and "
            "persisted ingestion status."
        ),
    },
    {
        "name": "incidents",
        "description": (
            "Incident lifecycle, alert association, assignment, investigation "
            "notes, timeline and statistics."
        ),
    },
    {
        "name": "policies",
        "description": (
            "Policy management, deterministic dry-run evaluation, explainable "
            "decisions and approval workflow. No action is executed."
        ),
    },
    {
        "name": "firewall",
        "description": (
            "Restricted Ubuntu UFW helper over key-verified SSH: health, status, "
            "rules, blocked IPs and manual block/unblock (dry-run by default)."
        ),
    },
    {
        "name": "response",
        "description": (
            "Automated response modes (dry-run/approval/auto-block), pending "
            "approvals, action history and block expiration management."
        ),
    },
]


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    logger.info(
        "Starting %s v%s (environment=%s)",
        settings.app_name,
        settings.app_version,
        settings.environment,
    )
    # Single-administrator deployment: ensure the env-configured admin exists
    # (never deletes other accounts at startup; that is an explicit ops CLI).
    # Skipped for *_test databases so test runs never mutate the dev database.
    if not str(settings.database_url).rstrip("/").endswith("_test"):
        try:
            with SessionLocal() as session:
                ensure_single_admin(session, settings)
        except Exception:
            logger.exception("Initial administrator seeding failed; continuing startup.")
    hub.bind_loop(asyncio.get_running_loop())
    start_scheduler()
    start_latency_worker()
    # Resume scan jobs that were queued before a backend restart.
    try:
        with SessionLocal() as session:
            queue_payloads(session)
    except Exception:
        logger.exception("Queued scan job recovery failed; continuing startup.")
    try:
        yield
    finally:
        await stop_latency_worker()
        await stop_scheduler()
        logger.info("Shutting down %s", settings.app_name)


def create_application() -> FastAPI:
    settings = get_settings()
    configure_logging()

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=API_DESCRIPTION,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        openapi_tags=OPENAPI_TAGS,
        lifespan=lifespan,
    )

    # FastAPI 0.165 lazy-includes APIRouters; websocket routes were not
    # matched through _IncludedRouter in this version, so mount them
    # directly on the app router (paths are unchanged).
    for route in realtime_router.routes:
        application.router.routes.append(route)

    # Request correlation runs inside CORS so error responses still get CORS headers.
    application.add_middleware(RequestContextMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        # Required for the optional HttpOnly cookie flow. Origins remain explicit.
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Accept",
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Request-ID",
        ],
        expose_headers=["X-Request-ID"],
        max_age=600,
    )

    register_exception_handlers(application)
    application.include_router(api_router, prefix=settings.api_prefix)

    @application.get("/", include_in_schema=False)
    def root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs",
            "health": f"{settings.api_prefix}/system/health",
            "database_health": f"{settings.api_prefix}/system/database-health",
            "login": f"{settings.api_prefix}/auth/login",
            "current_user": f"{settings.api_prefix}/auth/me",
        }

    return application


app = create_application()
