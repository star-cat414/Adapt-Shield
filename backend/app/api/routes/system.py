"""System-level API routes."""

import threading
import time

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.host_metrics.client import HostMetricsClient
from app.models.user import User
from app.schemas.database_health import DatabaseHealthResponse
from app.schemas.errors import ErrorResponse
from app.schemas.health import HealthResponse
from app.schemas.host_metrics import HostMetricsRead
from app.schemas.infrastructure import InfrastructureHealthRead
from app.services import host_metrics_service, infrastructure_health
from app.services.health_service import build_system_health, check_database_health

router = APIRouter(prefix="/system", tags=["system"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Get control-plane health",
    description=(
        "Reports API liveness and database connectivity. Returns HTTP 200 while the API "
        "process is alive; inspect the status field and component states for degradation."
    ),
)
def health() -> HealthResponse:
    return build_system_health()


@router.get(
    "/database-health",
    response_model=DatabaseHealthResponse,
    summary="Check PostgreSQL connectivity",
    description=(
        "Returns the active database name when PostgreSQL is reachable. The response never "
        "contains connection strings, credentials or driver error details."
    ),
    responses={
        503: {
            "model": ErrorResponse,
            "description": "PostgreSQL is unavailable.",
        }
    },
)
def database_health(session: Session = Depends(get_db)) -> DatabaseHealthResponse:
    return check_database_health(session)


@router.get(
    "/infrastructure",
    response_model=InfrastructureHealthRead,
    summary="Get centralized infrastructure health",
    description=(
        "Independent real probes for FastAPI, PostgreSQL, the WebSocket hub, "
        "Ubuntu SSH (handshake + pinned host key + auth + hostname), UFW "
        "(via the restricted helper), Suricata/Nginx telemetry, and Wazuh. "
        "SSH/UFW results are cached briefly; pass refresh=true for a fresh "
        "probe. Never contains credentials."
    ),
)
def infrastructure(
    refresh: bool = False,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.SYSTEM_HEALTH_READ)),
) -> InfrastructureHealthRead:
    return infrastructure_health.get_infrastructure_health(
        session, force_refresh=refresh
    )


def get_host_metrics_client() -> HostMetricsClient:
    return HostMetricsClient.from_settings(get_settings())


@router.get(
    "/host-metrics",
    response_model=HostMetricsRead,
    summary="Get Ubuntu host metrics via the restricted helper",
    description=(
        "Read-only CPU/memory/disk/uptime/network counters from the Ubuntu lab host, "
        "collected over key-verified SSH by the forced-command metrics helper. Returns "
        "available=false with a safe error category when disabled or unreachable; never "
        "contains credentials or host paths beyond the interface name."
    ),
)
def host_metrics(
    client: HostMetricsClient = Depends(get_host_metrics_client),
    _: User = Depends(require_permissions(Permission.SYSTEM_HEALTH_READ)),
) -> HostMetricsRead:
    return _get_host_metrics_cached(client)


# Host metrics cost one SSH round-trip plus an in-helper CPU sampling window
# (seconds). Status pages only need ~10s freshness, so cache briefly at the
# route layer instead of re-running the helper on every page load.
_METRICS_CACHE_TTL_SECONDS = 10.0
_metrics_cache: tuple[float, HostMetricsRead] | None = None
_metrics_cache_lock = threading.Lock()


def _get_host_metrics_cached(client: HostMetricsClient) -> HostMetricsRead:
    global _metrics_cache
    now = time.monotonic()
    with _metrics_cache_lock:
        if (
            _metrics_cache is not None
            and now - _metrics_cache[0] < _METRICS_CACHE_TTL_SECONDS
        ):
            return _metrics_cache[1]
    result = host_metrics_service.get_host_metrics(client)
    with _metrics_cache_lock:
        _metrics_cache = (now, result)
    return result
