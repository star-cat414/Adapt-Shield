"""Live network-monitoring API routes (Phase 18).

All endpoints are authenticated reads. The live snapshot is the only
Ubuntu-touching call and goes through the restricted metrics helper over
key-verified SSH with a short in-process cache — the browser never talks
to Ubuntu directly.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.user import User
from app.schemas.latency import LatencyOverview
from app.services import latency_service, network_service

router = APIRouter(prefix="/network", tags=["network-monitoring"])


@router.get("/live", summary="Live interface counters, connections, hosts and ports")
def live_snapshot(
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> dict:
    return network_service.get_live_snapshot(session)


@router.get("/latency", response_model=LatencyOverview, summary="Live + historical response-time overview")
def latency_overview(
    hours: float = Query(default=168, ge=0.01, le=8760),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> LatencyOverview:
    return latency_service.get_overview(session, hours=hours)


@router.get("/latency/history", summary="Raw latency measurement history")
def latency_history(
    hours: float = Query(default=24, ge=0.01, le=8760),
    target_key: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=500, ge=1, le=2000),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> list[dict]:
    return latency_service.get_history(session, hours=hours, target_key=target_key, limit=limit)


@router.get("/talkers", summary="Top talkers by observed security events")
def talkers(
    hours: float = Query(default=168, ge=0.01, le=8760),
    limit: int = Query(default=10, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> list[dict]:
    return network_service.get_talkers(session, hours=hours, limit=limit)


@router.get("/protocols", summary="Protocol distribution of Suricata events")
def protocols(
    hours: float = Query(default=168, ge=0.01, le=8760),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> list[dict]:
    return network_service.get_protocols(session, hours=hours)


@router.get("/timeseries", summary="Suricata event counts over time")
def timeseries(
    hours: float = Query(default=168, ge=0.01, le=8760),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> list[dict]:
    return network_service.get_timeseries(session, hours=hours)
