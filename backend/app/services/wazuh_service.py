"""Wazuh integration business logic.

The service keeps FastAPI handlers thin, owns the read-only alert synchronization
transaction, and converts upstream failures into safe categorized API errors.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import ConflictError
from app.integrations.wazuh.exceptions import (
    WazuhError,
    WazuhErrorCategory,
    invalid_request,
    invalid_response,
    not_configured,
)
from app.integrations.wazuh.indexer import (
    WazuhIndexerClient,
    default_window,
    normalize_time_window,
)
from app.integrations.wazuh.manager import (
    WazuhManagerClient,
    get_shared_manager_client,
)
from app.integrations.wazuh.normalization import (
    InvalidWazuhAlert,
    NormalizedAlert,
    alert_to_dto,
    normalize_wazuh_alert,
)
from app.schemas.wazuh import (
    WazuhAgent,
    WazuhAgentList,
    WazuhAlertDetail,
    WazuhAlertSearchResponse,
    WazuhAlertSummary,
    WazuhConnectionStatus,
    WazuhHealthResponse,
    WazuhManagerInfo,
    WazuhSyncRequest,
    WazuhSyncStats,
)
from app.services.alert_ingestion.ingestion_service import INGESTION_LOCK, run_ingestion

logger = logging.getLogger("air.wazuh.service")

# Shared with the Phase 5 ingestion pipeline so manual sync, manual ingest and
# the background scheduler can never overlap within one API process.
_SYNC_LOCK = INGESTION_LOCK
_STATE_LOCK = threading.Lock()
_LAST_SYNC_AT: datetime | None = None
_LAST_SYNC_STATUS: str | None = None


def get_sync_state() -> tuple[datetime | None, str | None]:
    with _STATE_LOCK:
        return _LAST_SYNC_AT, _LAST_SYNC_STATUS


def _set_sync_state(*, status: str, at: datetime | None = None) -> None:
    global _LAST_SYNC_AT, _LAST_SYNC_STATUS
    with _STATE_LOCK:
        _LAST_SYNC_STATUS = status
        if at is not None:
            _LAST_SYNC_AT = at


def _manager_status(settings: Settings) -> WazuhConnectionStatus:
    if not settings.wazuh_manager_configured:
        return WazuhConnectionStatus(configured=False, reachable=False)

    started = time.perf_counter()
    try:
        info = get_shared_manager_client(settings).get_info()
    except WazuhError as exc:
        return WazuhConnectionStatus(
            configured=True,
            reachable=False,
            latency_ms=_elapsed_ms(started),
            detail=exc.message,
            error_category=exc.category.value,
        )
    return WazuhConnectionStatus(
        configured=True,
        reachable=True,
        latency_ms=_elapsed_ms(started),
        version=info.get("version"),
        detail="Wazuh Manager API reachable.",
    )


def _indexer_status(settings: Settings) -> WazuhConnectionStatus:
    if not settings.wazuh_indexer_configured:
        return WazuhConnectionStatus(configured=False, reachable=False)

    started = time.perf_counter()
    try:
        with WazuhIndexerClient.from_settings(settings) as client:
            info = client.get_cluster_info()
            index_available = client.index_exists()
    except WazuhError as exc:
        return WazuhConnectionStatus(
            configured=True,
            reachable=False,
            latency_ms=_elapsed_ms(started),
            detail=exc.message,
            error_category=exc.category.value,
        )
    return WazuhConnectionStatus(
        configured=True,
        reachable=True,
        latency_ms=_elapsed_ms(started),
        version=info.get("version"),
        detail=(
            f"Alert index pattern '{settings.wazuh_indexer_alerts_index}' is available."
            if index_available
            else f"Alert index pattern '{settings.wazuh_indexer_alerts_index}' was not found."
        ),
        error_category=None if index_available else WazuhErrorCategory.INDEX_NOT_FOUND.value,
    )


def build_health(settings: Settings | None = None) -> WazuhHealthResponse:
    settings = settings or get_settings()
    # Probe Manager and Indexer concurrently: both are independent network
    # calls, and sequential probing sums their latencies on every status page.
    with ThreadPoolExecutor(max_workers=2) as pool:
        manager_future = pool.submit(_manager_status, settings)
        indexer_future = pool.submit(_indexer_status, settings)
        manager = manager_future.result()
        indexer = indexer_future.result()
    last_sync_at, last_sync_status = get_sync_state()

    if not settings.wazuh_manager_configured and not settings.wazuh_indexer_configured:
        status = "not_configured"
    elif (
        settings.wazuh_manager_configured
        and settings.wazuh_indexer_configured
        and manager.reachable
        and indexer.reachable
        and indexer.error_category is None
    ):
        status = "ok"
    else:
        status = "degraded"

    return WazuhHealthResponse(
        status=status,
        manager=manager,
        indexer=indexer,
        alerts_index=settings.wazuh_indexer_alerts_index,
        last_sync_at=last_sync_at,
        last_sync_status=last_sync_status,
        timestamp=datetime.now(UTC),
    )


def get_manager_info(client: WazuhManagerClient) -> WazuhManagerInfo:
    return WazuhManagerInfo(connected=True, **client.get_info())


def list_agents(
    client: WazuhManagerClient,
    *,
    limit: int,
    offset: int,
    status: str | None = None,
    search: str | None = None,
) -> WazuhAgentList:
    items, total = client.list_agents(
        limit=limit,
        offset=offset,
        status=status,
        search=search,
    )
    return WazuhAgentList(
        total=total,
        limit=limit,
        offset=offset,
        items=[WazuhAgent.model_validate(item) for item in items],
    )


def get_agent(client: WazuhManagerClient, agent_id: str) -> WazuhAgent:
    return WazuhAgent.model_validate(client.get_agent(agent_id))


def resolve_search_window(
    *,
    since: datetime | None,
    until: datetime | None,
    default_lookback_minutes: int,
    max_window_hours: int,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    current = (now or datetime.now(UTC)).astimezone(UTC)
    if since is None and until is None:
        since, until = default_window(
            lookback_minutes=default_lookback_minutes,
            now=current,
        )
    elif since is not None and until is None:
        until = current
    elif since is None and until is not None:
        since = until - timedelta(minutes=default_lookback_minutes)
    assert since is not None and until is not None
    return normalize_time_window(
        since,
        until,
        max_window_hours=max_window_hours,
    )


def search_alerts(
    client: WazuhIndexerClient,
    *,
    since: datetime,
    until: datetime,
    limit: int,
    offset: int,
    min_level: int | None = None,
    max_level: int | None = None,
    agent_name: str | None = None,
    rule_id: str | None = None,
    sort_order: str = "desc",
) -> WazuhAlertSearchResponse:
    total, hits = client.search_alerts(
        since=since,
        until=until,
        limit=limit,
        offset=offset,
        min_level=min_level,
        max_level=max_level,
        agent_name=agent_name,
        rule_id=rule_id,
        sort_order=sort_order,
    )

    items: list[WazuhAlertSummary] = []
    skipped = 0
    for hit in hits:
        try:
            normalized = normalize_wazuh_alert(hit)
        except InvalidWazuhAlert:
            skipped += 1
            continue
        items.append(WazuhAlertSummary.model_validate(alert_to_dto(normalized)))
    if skipped:
        logger.warning(
            "Skipped %s malformed Wazuh alert document(s) while listing alerts.",
            skipped,
        )

    return WazuhAlertSearchResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=items,
    )


def get_alert(client: WazuhIndexerClient, alert_id: str) -> WazuhAlertDetail:
    hit = client.get_alert(alert_id)
    try:
        normalized = normalize_wazuh_alert(hit)
    except InvalidWazuhAlert:
        raise invalid_response("Indexer") from None
    return WazuhAlertDetail.model_validate(
        alert_to_dto(normalized, include_raw=True)
    )


def sync_wazuh_alerts(
    session: Session,
    *,
    indexer_client: WazuhIndexerClient,
    request: WazuhSyncRequest | None = None,
    settings: Settings | None = None,
    trigger: str = "manual",
) -> WazuhSyncStats:
    """Synchronize Wazuh alerts via the shared Phase 5 ingestion pipeline.

    Existing alerts are never deleted or rewritten, so analyst triage state is
    preserved. Deduplication uses ``alerts.wazuh_alert_id`` and only one run is
    allowed per API process at a time (the shared ingestion lock).
    """

    settings = settings or get_settings()
    if not settings.wazuh_indexer_configured:
        raise not_configured("Indexer")

    _set_sync_state(status="running")
    try:
        stats = run_ingestion(
            session,
            indexer_client=indexer_client,
            request=request,
            settings=settings,
            trigger=trigger,
        )
    except ConflictError:
        raise
    except Exception:
        _set_sync_state(status="failed")
        raise

    _set_sync_state(status="completed", at=stats.completed_at)
    return WazuhSyncStats(
        fetched=stats.fetched,
        created=stats.inserted,
        duplicates=stats.duplicates,
        skipped_invalid=stats.invalid,
        pages=stats.pages,
        window_start=stats.window_start,
        window_end=stats.window_end,
        duration_ms=stats.duration_ms,
        completed_at=stats.completed_at or datetime.now(UTC),
    )

def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 2)
