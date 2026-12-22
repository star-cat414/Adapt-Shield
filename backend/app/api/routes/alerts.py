"""Phase 5 stored-alert API routes.

Reads come from PostgreSQL (``alerts:read``). Manual ingestion reuses the
Phase 4 Wazuh Indexer client and the shared ingestion lock, and requires the
existing ``wazuh:sync`` permission (Administrator/Operator). The browser never
contacts Wazuh directly.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Body, Depends, Path, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.api.routes.integrations import get_indexer_client
from app.core.exceptions import NotFoundError
from app.core.permissions import Permission
from app.db.session import get_db
from app.integrations.wazuh.indexer import WazuhIndexerClient
from app.models.user import User
from app.schemas.alert import (
    AlertListResponse,
    AlertStatusUpdate,
    IngestionRequest,
    IngestionResult,
    IngestionStatusResponse,
    StoredAlertDetail,
)
from app.services.alert_ingestion.ingestion_service import (
    get_ingestion_status,
    run_ingestion,
)
from app.services.alert_service import (
    AlertFilters,
    get_alert,
    list_alerts,
    update_alert_status,
)
from app.services.audit_service import record_audit_safely, safe_client_ip

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=AlertListResponse, summary="List locally stored alerts")
def list_stored_alerts(
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    rule_level_min: int | None = Query(default=None, ge=0, le=15),
    rule_level_max: int | None = Query(default=None, ge=0, le=15),
    source_ip: str | None = Query(default=None, max_length=64),
    destination_ip: str | None = Query(default=None, max_length=64),
    agent_name: str | None = Query(default=None, max_length=128),
    rule_id: str | None = Query(default=None, max_length=64),
    protocol: str | None = Query(default=None, max_length=16),
    status: str | None = Query(
        default=None,
        pattern="^(new|acknowledged|triaged|closed|false_positive)$",
    ),
    source_type: str | None = Query(
        default=None,
        pattern="^(suricata|nginx|wazuh|unknown)$",
    ),
    category: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=128),
    rule_ids: str | None = Query(default=None, max_length=512),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=1000),
    sort_by: Literal["alert_timestamp", "rule_level", "created_at"] = Query(
        default="alert_timestamp"
    ),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> AlertListResponse:
    return list_alerts(
        session,
        AlertFilters(
            start_time=start_time,
            end_time=end_time,
            rule_level_min=rule_level_min,
            rule_level_max=rule_level_max,
            source_ip=source_ip,
            destination_ip=destination_ip,
            agent_name=agent_name,
            rule_id=rule_id,
            protocol=protocol,
            status=status,
            source_type=source_type,
            category=category,
            search=search,
            rule_ids=rule_ids,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_order=sort_order,
        ),
    )


@router.get(
    "/ingestion/status",
    response_model=IngestionStatusResponse,
    summary="Get the latest alert ingestion status",
)
def ingestion_status(
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> IngestionStatusResponse:
    return get_ingestion_status(session)


@router.get(
    "/{alert_id}",
    response_model=StoredAlertDetail,
    summary="Get a stored alert with its original Wazuh JSON",
)
def stored_alert_detail(
    alert_id: str = Path(min_length=1, max_length=160),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> StoredAlertDetail:
    alert = get_alert(session, alert_id)
    if alert is None:
        raise NotFoundError("Alert not found.")
    return alert


@router.patch(
    "/{alert_id}/status",
    response_model=StoredAlertDetail,
    summary="Update a stored alert's lifecycle status",
)
def update_stored_alert_status(
    payload: AlertStatusUpdate,
    request: Request,
    alert_id: str = Path(min_length=1, max_length=160),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.ALERTS_UPDATE)),
) -> StoredAlertDetail:
    detail = update_alert_status(session, alert_id, payload.status)
    if detail is None:
        raise NotFoundError("Alert not found.")
    record_audit_safely(
        session,
        action="alert.status_updated",
        resource_type="alert",
        resource_id=str(detail.id),
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={"status": payload.status},
    )
    return detail


@router.post(
    "/ingest",
    response_model=IngestionResult,
    summary="Trigger manual alert ingestion from Wazuh",
    description=(
        "Fetches alerts from the configured Wazuh Indexer, normalizes and deduplicates "
        "them, and inserts new rows into PostgreSQL. Existing alerts are never deleted "
        "or overwritten. Administrator or Operator permission is required."
    ),
)
def ingest_alerts(
    request: Request,
    payload: IngestionRequest | None = Body(default=None),
    client: WazuhIndexerClient = Depends(get_indexer_client),
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.WAZUH_SYNC)),
) -> IngestionResult:
    stats = run_ingestion(session, indexer_client=client, request=payload, trigger="manual")
    record_audit_safely(
        session,
        action="alerts.ingest",
        resource_type="alerts",
        user_id=user.id,
        ip_address=safe_client_ip(request),
        details={
            "fetched": stats.fetched,
            "inserted": stats.inserted,
            "duplicates": stats.duplicates,
            "invalid": stats.invalid,
            "trigger": stats.trigger,
        },
    )
    return IngestionResult(
        status="completed",
        trigger=stats.trigger,
        fetched=stats.fetched,
        processed=stats.processed,
        inserted=stats.inserted,
        duplicates=stats.duplicates,
        invalid=stats.invalid,
        failed=stats.failed,
        pages=stats.pages,
        window_start=stats.window_start,  # type: ignore[arg-type]
        window_end=stats.window_end,  # type: ignore[arg-type]
        duration_ms=stats.duration_ms,
        started_at=stats.started_at,
        completed_at=stats.completed_at,
        error_summary=stats.error_summary,
    )
