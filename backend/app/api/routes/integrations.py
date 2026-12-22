"""Read-only Wazuh integration API routes.

All endpoints are authenticated and permission-checked by FastAPI. The browser never talks
to Wazuh; only this backend holds the Manager and Indexer credentials.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Body, Depends, Path, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.wazuh.indexer import WazuhIndexerClient
from app.integrations.wazuh.manager import (
    WazuhManagerClient,
    get_shared_manager_client,
)
from app.models.user import User
from app.schemas.wazuh import (
    WazuhAgent,
    WazuhAgentList,
    WazuhAlertDetail,
    WazuhAlertSearchResponse,
    WazuhHealthResponse,
    WazuhManagerInfo,
    WazuhSyncRequest,
    WazuhSyncStats,
)
from app.services import wazuh_service
from app.services.audit_service import record_audit_safely, safe_client_ip

router = APIRouter(prefix="/integrations/wazuh", tags=["wazuh"])


def get_manager_client() -> Iterator[WazuhManagerClient]:
    # Shared process-wide client: token and connections are reused across
    # requests instead of re-authenticating per request.
    yield get_shared_manager_client(get_settings())


def get_indexer_client() -> Iterator[WazuhIndexerClient]:
    client = WazuhIndexerClient.from_settings(get_settings())
    try:
        yield client
    finally:
        client.close()


@router.get(
    "/health",
    response_model=WazuhHealthResponse,
    summary="Check Wazuh Manager and Indexer connectivity",
    description=(
        "Probes both Wazuh APIs from the backend and reports safe connection categories. "
        "No credentials or raw upstream responses are returned."
    ),
)
def health(
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
    settings: Settings = Depends(get_settings),
) -> WazuhHealthResponse:
    return wazuh_service.build_health(settings)


@router.get(
    "/manager",
    response_model=WazuhManagerInfo,
    summary="Get Wazuh Manager information",
)
def manager_info(
    client: WazuhManagerClient = Depends(get_manager_client),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhManagerInfo:
    return wazuh_service.get_manager_info(client)


@router.get(
    "/agents",
    response_model=WazuhAgentList,
    summary="List Wazuh agents",
)
def agents(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    status: str | None = Query(
        default=None,
        pattern="^(active|disconnected|pending|never_connected)$",
    ),
    search: str | None = Query(default=None, max_length=128),
    client: WazuhManagerClient = Depends(get_manager_client),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhAgentList:
    if search is not None:
        search = search.strip() or None
    return wazuh_service.list_agents(
        client,
        limit=limit,
        offset=offset,
        status=status,
        search=search,
    )


@router.get(
    "/agents/{agent_id}",
    response_model=WazuhAgent,
    summary="Get a Wazuh agent",
)
def agent_detail(
    agent_id: str = Path(min_length=1, max_length=10),
    client: WazuhManagerClient = Depends(get_manager_client),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhAgent:
    return wazuh_service.get_agent(client, agent_id)


@router.get(
    "/alerts",
    response_model=WazuhAlertSearchResponse,
    summary="Search recent Wazuh alerts",
    description=(
        "Queries only the configured Wazuh alert index pattern. Time filters are bounded "
        "and all query input is validated before a structured query is sent."
    ),
)
def alerts(
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    min_level: int | None = Query(default=None, ge=0, le=15),
    max_level: int | None = Query(default=None, ge=0, le=15),
    agent_name: str | None = Query(default=None, max_length=128),
    rule_id: str | None = Query(default=None, pattern=r"^[0-9]{1,10}$"),
    sort: Literal["asc", "desc"] = Query(default="desc"),
    client: WazuhIndexerClient = Depends(get_indexer_client),
    settings: Settings = Depends(get_settings),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhAlertSearchResponse:
    window_start, window_end = wazuh_service.resolve_search_window(
        since=since,
        until=until,
        default_lookback_minutes=settings.wazuh_sync_lookback_minutes,
        max_window_hours=settings.wazuh_sync_max_window_hours,
    )
    if agent_name is not None:
        agent_name = agent_name.strip() or None
    return wazuh_service.search_alerts(
        client,
        since=window_start,
        until=window_end,
        limit=limit,
        offset=offset,
        min_level=min_level,
        max_level=max_level,
        agent_name=agent_name,
        rule_id=rule_id,
        sort_order=sort,
    )


@router.get(
    "/alerts/{alert_id}",
    response_model=WazuhAlertDetail,
    summary="Get a Wazuh alert with its original JSON",
)
def alert_detail(
    alert_id: str = Path(min_length=1, max_length=160),
    client: WazuhIndexerClient = Depends(get_indexer_client),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhAlertDetail:
    return wazuh_service.get_alert(client, alert_id)


@router.post(
    "/sync",
    response_model=WazuhSyncStats,
    summary="Synchronize recent Wazuh alerts into PostgreSQL",
    description=(
        "Fetches recent alerts from the configured Wazuh Indexer and inserts new normalized "
        "rows. Existing alerts are never deleted or overwritten. Administrator or Operator "
        "permission is required."
    ),
)
def sync_alerts(
    request: Request,
    payload: WazuhSyncRequest | None = Body(default=None),
    client: WazuhIndexerClient = Depends(get_indexer_client),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WAZUH_SYNC)),
) -> WazuhSyncStats:
    stats = wazuh_service.sync_wazuh_alerts(
        session,
        indexer_client=client,
        request=payload,
    )
    record_audit_safely(
        session,
        action="wazuh.sync",
        resource_type="wazuh_alerts",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={
            "fetched": stats.fetched,
            "created": stats.created,
            "duplicates": stats.duplicates,
            "skipped_invalid": stats.skipped_invalid,
        },
    )
    return stats
