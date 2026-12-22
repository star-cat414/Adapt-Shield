"""Phase 10 dashboard aggregation + audit-log routes (read-only)."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.dashboard import AuditLogListResponse, DashboardOverviewRead
from app.services.dashboard_service import AuditFilters, get_overview, list_audit_logs

router = APIRouter(tags=["dashboard"])


@router.get(
    "/dashboard/overview",
    response_model=DashboardOverviewRead,
    summary="Get SOC dashboard overview aggregates",
)
def dashboard_overview(
    range_hours: float = Query(default=24),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> DashboardOverviewRead:
    return get_overview(session, range_hours=range_hours)


@router.get(
    "/audit-logs",
    response_model=AuditLogListResponse,
    summary="List audit log entries",
)
def audit_logs(
    search: str | None = Query(default=None, max_length=128),
    action: str | None = Query(default=None, max_length=128),
    resource_type: str | None = Query(default=None, max_length=64),
    user_id: uuid.UUID | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.AUDIT_READ)),
) -> AuditLogListResponse:
    return list_audit_logs(
        session,
        AuditFilters(
            search=search,
            action=action,
            resource_type=resource_type,
            user_id=user_id,
            start_time=start_time,
            end_time=end_time,
            page=page,
            page_size=page_size,
        ),
    )
