"""Phase 15 continuous Wazuh synchronization control routes.

Status merges the in-process scheduler state, a live tunnel TCP probe and
the persisted ingestion status. Start/stop are runtime controls
(process-local, audited); the boot-time default remains
``WAZUH_SYNC_ENABLED`` (false). Run-once reuses the exact manual sync path
of ``POST /integrations/wazuh/sync``.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Body, Depends, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.wazuh.indexer import WazuhIndexerClient
from app.models.user import User
from app.schemas.wazuh import (
    WazuhSyncRequest,
    WazuhSyncStats,
    WazuhSyncStatusRead,
    WazuhTunnelStatus,
)
from app.services import wazuh_scheduler, wazuh_service
from app.services.alert_ingestion.ingestion_service import get_ingestion_status
from app.services.audit_service import record_audit, safe_client_ip

router = APIRouter(prefix="/wazuh/sync", tags=["wazuh-sync"])


def _build_status(session: Session, settings: Settings) -> WazuhSyncStatusRead:
    snapshot = wazuh_scheduler.scheduler_snapshot()
    ingestion = get_ingestion_status(session)
    probe = wazuh_scheduler.probe_tunnel(settings)
    return WazuhSyncStatusRead(
        scheduler_enabled_by_config=settings.wazuh_sync_enabled,
        scheduler_runtime_enabled=bool(snapshot["runtime_enabled"]),
        scheduler_running=bool(snapshot["task_running"]),
        scheduler_leader=bool(snapshot["leader"]),
        interval_seconds=settings.wazuh_sync_interval_seconds,
        lookback_minutes=settings.wazuh_sync_lookback_minutes,
        max_alerts_per_sync=settings.wazuh_max_alerts_per_sync,
        retry_base_seconds=settings.wazuh_sync_retry_base_seconds,
        retry_max_seconds=settings.wazuh_sync_retry_max_seconds,
        tunnel=WazuhTunnelStatus(
            checked_at=probe["checked_at"],
            manager_configured=bool(probe["manager_configured"]),
            manager_port_open=probe["manager_port_open"],
            indexer_configured=bool(probe["indexer_configured"]),
            indexer_port_open=probe["indexer_port_open"],
        ),
        last_run_started_at=snapshot["last_run_started_at"],
        last_run_finished_at=snapshot["last_run_finished_at"],
        last_success_at=snapshot["last_success_at"],
        last_error_category=snapshot["last_error_category"],
        last_error_at=snapshot["last_error_at"],
        consecutive_failures=int(snapshot["consecutive_failures"]),
        next_run_at=snapshot["next_run_at"],
        last_fetched=snapshot["last_fetched"],
        last_created=snapshot["last_created"],
        last_duplicates=snapshot["last_duplicates"],
        ingestion_running=ingestion.running,
        ingestion_status=ingestion.status,
        ingestion_last_successful_sync_at=ingestion.last_successful_sync_at,
        ingestion_completed_at=ingestion.completed_at,
        ingestion_error_summary=ingestion.error_summary,
    )


@router.get(
    "/status",
    response_model=WazuhSyncStatusRead,
    summary="Get continuous synchronization status",
)
def sync_status(
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _: User = Depends(require_permissions(Permission.WAZUH_READ)),
) -> WazuhSyncStatusRead:
    return _build_status(session, settings)


@router.post(
    "/start",
    response_model=WazuhSyncStatusRead,
    summary="Start scheduled synchronization (runtime)",
)
async def sync_start(
    request: Request,
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(require_permissions(Permission.WAZUH_SYNC)),
) -> WazuhSyncStatusRead:
    started = await wazuh_scheduler.start_sync_scheduler()
    record_audit(
        session,
        action="wazuh.sync_scheduler_started" if started else "wazuh.sync_scheduler_start_failed",
        resource_type="wazuh_sync_scheduler",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={"started": started, "at": datetime.now().isoformat()},
    )
    session.commit()
    return _build_status(session, settings)


@router.post(
    "/stop",
    response_model=WazuhSyncStatusRead,
    summary="Stop scheduled synchronization (runtime)",
)
async def sync_stop(
    request: Request,
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(require_permissions(Permission.WAZUH_SYNC)),
) -> WazuhSyncStatusRead:
    await wazuh_scheduler.stop_sync_scheduler()
    record_audit(
        session,
        action="wazuh.sync_scheduler_stopped",
        resource_type="wazuh_sync_scheduler",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={"at": datetime.now().isoformat()},
    )
    session.commit()
    return _build_status(session, settings)


@router.post(
    "/run-once",
    response_model=WazuhSyncStats,
    summary="Run one synchronization now",
)
def sync_run_once(
    request: Request,
    payload: WazuhSyncRequest | None = Body(default=None),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WAZUH_SYNC)),
) -> WazuhSyncStats:
    settings = get_settings()
    with WazuhIndexerClient.from_settings(settings) as client:
        stats = wazuh_service.sync_wazuh_alerts(
            session, indexer_client=client, request=payload
        )
    record_audit(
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
            "trigger": "run-once",
        },
    )
    session.commit()
    return stats
