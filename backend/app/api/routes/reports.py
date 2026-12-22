"""Phase 12 SOC reports & security analytics routes."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.reports import (
    ReportExportRequest,
    ReportHistoryListResponse,
    ReportsOverviewRead,
)
from app.services import reports_service
from app.services.audit_service import safe_client_ip

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/overview", response_model=ReportsOverviewRead, summary="Get SOC report aggregates")
def reports_overview(
    range_hours: int | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|informational)$"),
    category: str | None = Query(default=None, max_length=64),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.REPORTS_READ)),
) -> ReportsOverviewRead:
    return reports_service.get_overview(
        session,
        start_time=start_time,
        end_time=end_time,
        range_hours=range_hours,
        severity=severity,
        category=category,
    )


def _prepare_export(
    payload: ReportExportRequest, actor: User
) -> tuple[datetime, datetime]:
    if payload.report_type == "audit":
        reports_service.ensure_audit_export_allowed(actor)
    return reports_service.resolve_period(
        start_time=payload.start_time,
        end_time=payload.end_time,
        range_hours=payload.range_hours,
    )[:2]


@router.post("/export/csv", summary="Export a report as CSV")
def export_csv(
    payload: ReportExportRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.REPORTS_READ)),
) -> Response:
    start, end = _prepare_export(payload, user)
    content, row_count, truncated = reports_service.generate_csv(
        session,
        report_type=payload.report_type,
        start=start,
        end=end,
        severity=payload.severity,
        category=payload.category,
    )
    reports_service.record_report_audit(
        session,
        actor=user,
        report_type=payload.report_type,
        export_format="csv",
        start=start,
        end=end,
        severity=payload.severity,
        category=payload.category,
        row_count=row_count,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="air-soc-{payload.report_type}-{stamp}.csv"',
            "X-Export-Truncated": "true" if truncated else "false",
        },
    )


@router.post("/export/pdf", summary="Export a report as PDF")
def export_pdf(
    payload: ReportExportRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.REPORTS_READ)),
) -> Response:
    start, end = _prepare_export(payload, user)
    content, row_count = reports_service.generate_pdf(
        session,
        report_type=payload.report_type,
        start=start,
        end=end,
        severity=payload.severity,
        category=payload.category,
    )
    reports_service.record_report_audit(
        session,
        actor=user,
        report_type=payload.report_type,
        export_format="pdf",
        start=start,
        end=end,
        severity=payload.severity,
        category=payload.category,
        row_count=row_count,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    return Response(
        content=content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="air-soc-{payload.report_type}-{stamp}.pdf"',
        },
    )


@router.get("/history", response_model=ReportHistoryListResponse, summary="List generated reports")
def report_history(
    report_type: str | None = Query(default=None, max_length=32),
    export_format: str | None = Query(default=None, max_length=8),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.REPORTS_READ)),
) -> ReportHistoryListResponse:
    return reports_service.list_history(
        session,
        report_type=report_type,
        export_format=export_format,
        page=page,
        page_size=page_size,
    )
