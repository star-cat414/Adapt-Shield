"""Security Testing Center API routes (Phase 19)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.dependencies.permissions import require_permissions
from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import get_db
from app.models.scan_job import ScanJob
from app.models.user import User
from app.schemas.security_testing import (
    HydraCreate,
    NiktoCreate,
    NmapCreate,
    PingCreate,
    ScanJobDetail,
    ScanJobListResponse,
    ScanJobRead,
)
from app.services.security_testing import service as testing_service

router = APIRouter(prefix="/security-tools", tags=["security-testing"])


def _submit(job: ScanJob) -> None:
    testing_service._submit(str(job.id), testing_service.build_payload(job))


@router.get("", response_model=ScanJobListResponse, summary="List scan jobs / test history")
def list_scan_jobs(
    tool: str | None = Query(default=None, max_length=16),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> ScanJobListResponse:
    return testing_service.list_jobs(session, tool=tool, page=page, page_size=page_size)


@router.get("/scan-history", response_model=ScanJobListResponse, summary="Scan history (alias of list)")
def scan_history(
    tool: str | None = Query(default=None, max_length=16),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> ScanJobListResponse:
    return testing_service.list_jobs(session, tool=tool, page=page, page_size=page_size)


@router.post("/ping", response_model=ScanJobRead, summary="Queue an authorized ping test")
def ping_test(
    payload: PingCreate,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    settings: Settings = Depends(get_settings),
) -> ScanJob:
    job = testing_service.start_ping(session, user, payload, settings)
    _submit(job)
    return job


@router.post("/nmap", response_model=ScanJobRead, summary="Queue an authorized nmap scan")
def nmap_test(
    payload: NmapCreate,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    settings: Settings = Depends(get_settings),
) -> ScanJob:
    job = testing_service.start_nmap(session, user, payload, settings)
    _submit(job)
    return job


@router.post("/nikto", response_model=ScanJobRead, summary="Queue an authorized nikto assessment")
def nikto_test(
    payload: NiktoCreate,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    settings: Settings = Depends(get_settings),
) -> ScanJob:
    job = testing_service.start_nikto(session, user, payload, settings)
    _submit(job)
    return job


@router.post("/hydra", response_model=ScanJobRead, summary="Queue a controlled hydra resilience test")
def hydra_test(
    payload: HydraCreate,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
    settings: Settings = Depends(get_settings),
) -> ScanJob:
    job = testing_service.start_hydra(session, user, payload, settings)
    _submit(job)
    return job


@router.get("/{job_id}", response_model=ScanJobDetail, summary="Get a scan job with results")
def scan_job_detail(
    job_id: uuid.UUID,
    session: Session = Depends(get_db),
    _: User = Depends(require_permissions(Permission.ALERTS_READ)),
) -> ScanJobDetail:
    return testing_service.get_job_detail(session, job_id)


@router.post("/{job_id}/stop", response_model=ScanJobRead, summary="Stop a queued/running scan job")
def stop_scan_job(
    job_id: uuid.UUID,
    session: Session = Depends(get_db),
    user: User = Depends(require_permissions(Permission.SYSTEM_SETTINGS_MANAGE)),
) -> ScanJob:
    return testing_service.stop_job(session, job_id, user)
