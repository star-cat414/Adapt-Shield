"""Phase 11 investigation + threat-intelligence routes (read-mostly)."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.investigation import (
    IPInvestigationRead,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorListResponse,
    ThreatIndicatorRead,
    ThreatIndicatorUpdateRequest,
    ThreatSyncResult,
)
from app.services import investigation_service
from app.services.audit_service import safe_client_ip

router = APIRouter(tags=["investigation"])


@router.get(
    "/investigation/ip",
    response_model=IPInvestigationRead,
    summary="Investigate an IP from locally observed telemetry",
)
def ip_investigation(
    address: str = Query(min_length=1, max_length=64),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> IPInvestigationRead:
    return investigation_service.get_ip_investigation(session, address=address, settings=settings)


@router.get(
    "/threat-intel/indicators",
    response_model=ThreatIndicatorListResponse,
    summary="List threat indicators",
)
def list_indicators(
    kind: Literal["ip", "domain", "url", "hash"] | None = Query(default=None),
    category: str | None = Query(default=None, max_length=64),
    confidence: Literal["low", "medium", "high"] | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.INCIDENTS_READ)),
) -> ThreatIndicatorListResponse:
    return investigation_service.list_indicators(
        session,
        investigation_service.IndicatorFilters(
            kind=kind, category=category, confidence=confidence,
            search=search, page=page, page_size=page_size,
        ),
    )


@router.post(
    "/threat-intel/sync-from-alerts",
    response_model=ThreatSyncResult,
    summary="Derive IP indicators from stored alerts",
)
def sync_from_alerts(
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> ThreatSyncResult:
    result = investigation_service.sync_from_alerts(
        session, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return result


@router.post(
    "/threat-intel/indicators",
    response_model=ThreatIndicatorRead,
    summary="Create a threat indicator",
    status_code=201,
)
def create_indicator(
    payload: ThreatIndicatorCreateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> ThreatIndicatorRead:
    item = investigation_service.create_indicator(
        session,
        actor=user,
        kind=payload.kind,
        value=payload.value,
        category=payload.category,
        confidence=payload.confidence,
        source=payload.source,
        comment=payload.comment,
        ip_address=safe_client_ip(request),
    )
    session.commit()
    return item


@router.put(
    "/threat-intel/indicators/{indicator_id}",
    response_model=ThreatIndicatorRead,
    summary="Update a threat indicator",
)
def update_indicator(
    indicator_id: uuid.UUID,
    payload: ThreatIndicatorUpdateRequest,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> ThreatIndicatorRead:
    item = investigation_service.get_indicator_or_404(session, indicator_id)
    updated = investigation_service.update_indicator(
        session, item, actor=user, payload=payload, ip_address=safe_client_ip(request)
    )
    session.commit()
    return updated


@router.delete(
    "/threat-intel/indicators/{indicator_id}",
    summary="Delete a threat indicator",
)
def delete_indicator(
    indicator_id: uuid.UUID,
    request: Request,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.INCIDENTS_UPDATE)),
) -> dict[str, bool]:
    item = investigation_service.get_indicator_or_404(session, indicator_id)
    investigation_service.delete_indicator(
        session, item, actor=user, ip_address=safe_client_ip(request)
    )
    session.commit()
    return {"deleted": True}
