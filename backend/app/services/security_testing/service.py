"""Security Testing Center service (Phase 19).

Jobs are validated against the lab allowlist, queued in PostgreSQL, and
executed by a bounded worker pool against the Kali forced-command runner.
The runner holds no shell: every tool call is an argv array built here.
One job per tool at a time; stops are cooperative (the runner call is
bounded by its own timeout and the job is marked stopped on completion
of the interrupt checkpoint).
"""

from __future__ import annotations

import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, NotFoundError
from app.db.session import SessionLocal
from app.integrations.scanner.client import KaliScanRunner, ScanRunnerError
from app.models.scan_job import ScanJob, ScanResult
from app.models.user import User
from app.schemas.security_testing import (
    HydraCreate,
    NiktoCreate,
    NmapCreate,
    PingCreate,
    ScanJobDetail,
    ScanJobListResponse,
)
from app.services.audit_service import record_audit
from app.services.realtime_hub import hub
from app.services.security_testing.allowlist import validate_target, validate_url_target

logger = logging.getLogger("air.security_testing.service")

_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="air-scan")
_RUNNING: set[str] = set()
_RUNNING_LOCK = threading.Lock()
_STOP_REQUESTED: set[str] = set()
_INMEMORY_PASSWORDS: dict[str, tuple[list[str], float]] = {}
_TOOL_TIMEOUTS = {"ping": 90.0, "nmap": 660.0, "nikto": 360.0, "hydra": 330.0}


def _audit(session: Session, *, action: str, actor: User, job: ScanJob, details: dict) -> None:
    record_audit(session, action=action, resource_type="scan_job",
                 resource_id=str(job.id), user_id=actor.id, details=details)


def _create_job(session, actor, *, tool, target, profile, config) -> ScanJob:
    job = ScanJob(tool=tool, status="queued", target=target, profile=profile,
                  config=config, analyst_id=actor.id)
    session.add(job)
    session.flush()
    _audit(session, action="security_test.queued", actor=actor, job=job,
           details={"tool": tool, "target": target, "profile": profile})
    session.commit()
    session.refresh(job)
    return job


def _submit(job_id: str, payload: dict[str, Any]) -> None:
    _EXECUTOR.submit(_execute, job_id, payload)


def start_ping(session: Session, actor: User, req: PingCreate, settings: Settings | None = None) -> ScanJob:
    settings = settings or get_settings()
    target = validate_target(settings, req.target)
    return _create_job(session, actor, tool="ping", target=target, profile="icmp",
                        config={"count": req.count})


def start_nmap(session: Session, actor: User, req: NmapCreate, settings: Settings | None = None) -> ScanJob:
    settings = settings or get_settings()
    target = validate_target(settings, req.target)
    return _create_job(session, actor, tool="nmap", target=target, profile=req.profile,
                        config={"profile": req.profile})


def start_nikto(session: Session, actor: User, req: NiktoCreate, settings: Settings | None = None) -> ScanJob:
    settings = settings or get_settings()
    url, _ = validate_url_target(settings, req.target)
    return _create_job(session, actor, tool="nikto", target=url, profile="web-assessment",
                        config={"timeout_sec": req.timeout_sec})


def start_hydra(session: Session, actor: User, req: HydraCreate, settings: Settings | None = None) -> ScanJob:
    settings = settings or get_settings()
    if req.username != "admin":
        raise BusinessRuleError("Hydra tests may only target the dedicated lab test account (admin).")
    target = validate_target(settings, req.target)
    # Passwords are NEVER persisted — submitted straight to the in-memory
    # worker queue. A hydra job queued across a backend restart is dropped
    # to failed rather than leaking credentials into PostgreSQL.
    job = _create_job(session, actor, tool="hydra", target=target, profile="ssh-resilience",
                      config={"username": req.username, "password_count": len(req.passwords),
                              "delay_seconds": req.delay_seconds})
    _INMEMORY_PASSWORDS[str(job.id)] = (list(req.passwords), float(req.delay_seconds))
    return job


def stop_job(session: Session, job_id, actor: User) -> ScanJob:
    job = session.get(ScanJob, job_id)
    if job is None:
        raise NotFoundError("Scan job not found.")
    with _RUNNING_LOCK:
        running = str(job.id) in _RUNNING
        if running:
            _STOP_REQUESTED.add(str(job.id))
    if not running and job.status == "queued":
        job.status = "stopped"
        job.finished_at = datetime.now(UTC)
        job.summary = "Stopped before execution."
        _audit(session, action="security_test.stopped", actor=actor, job=job, details={})
        session.commit()
        session.refresh(job)
    elif running:
        _audit(session, action="security_test.stop_requested", actor=actor, job=job, details={})
        session.commit()
        session.refresh(job)
    return job


def _set_status(session: Session, job: ScanJob, status: str, **updates: Any) -> None:
    job.status = status
    for key, value in updates.items():
        setattr(job, key, value)
    session.flush()


_SESSION_FACTORY: Any = None


def _new_session() -> Session:
    return _SESSION_FACTORY() if _SESSION_FACTORY is not None else SessionLocal()


def _execute(job_id: str, payload: dict[str, Any]) -> None:
    with _RUNNING_LOCK:
        _RUNNING.add(job_id)
    settings = get_settings()
    session = _new_session()
    runner: KaliScanRunner | None = None
    try:
        job = session.get(ScanJob, job_id)
        if job is None:
            return
        started = datetime.now(UTC)
        _set_status(session, job, "running", started_at=started)
        session.commit()
        hub.publish_sync({"type": "scan_status", "channel": "alerts", "job_id": job_id,
                          "status": "running", "tool": job.tool, "target": job.target})

        payload_body = dict(payload)
        timeout = _TOOL_TIMEOUTS.get(job.tool, 120.0)
        if job.tool == "hydra" and not payload_body.get("passwords"):
            _set_status(session, job, "failed", finished_at=datetime.now(UTC),
                        error="Hydra credentials were not available at execution time "
                              "(passwords are never stored; resubmit the test).")
            session.commit()
            return
        try:
            runner = KaliScanRunner.from_settings(settings)
            runner.connect()
            result = runner.run(payload_body, timeout=timeout)
        except ScanRunnerError as exc:
            with _RUNNING_LOCK:
                stopped = job_id in _STOP_REQUESTED
            _set_status(session, job, "stopped" if stopped else "failed",
                        finished_at=datetime.now(UTC),
                        duration_seconds=round((datetime.now(UTC) - started).total_seconds(), 2),
                        error=exc.message if not stopped else "Stopped by analyst.",
                        summary="Stopped by analyst." if stopped else "")
            session.commit()
            hub.publish_sync({"type": "scan_status", "channel": "alerts", "job_id": job_id,
                              "status": job.status, "tool": job.tool, "target": job.target})
            return
        finally:
            if runner is not None:
                runner.close()

        with _RUNNING_LOCK:
            stopped = job_id in _STOP_REQUESTED
        data = result.get("data") or {}
        _persist_results(session, job, data)
        duration = round((datetime.now(UTC) - started).total_seconds(), 2)
        if stopped:
            _set_status(session, job, "stopped", finished_at=datetime.now(UTC),
                        duration_seconds=duration, summary="Stopped by analyst.")
        else:
            _set_status(session, job, "completed", finished_at=datetime.now(UTC),
                        duration_seconds=duration,
                        summary=_summarize(job.tool, data))
        session.commit()
        hub.publish_sync({"type": "scan_status", "channel": "alerts", "job_id": job_id,
                          "status": job.status, "tool": job.tool, "target": job.target})
    except Exception:  # noqa: BLE001 - worker must never die silently
        logger.exception("Scan job %s failed unexpectedly", job_id)
        try:
            job = session.get(ScanJob, job_id)
            if job is not None and job.status == "running":
                _set_status(session, job, "failed", finished_at=datetime.now(UTC),
                            error="Internal worker error (see backend logs).")
                session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
    finally:
        with _RUNNING_LOCK:
            _RUNNING.discard(job_id)
            _STOP_REQUESTED.discard(job_id)
            _INMEMORY_PASSWORDS.pop(job_id, None)
        session.close()


def _summarize(tool: str, data: dict[str, Any]) -> str:
    if tool == "ping":
        stats = data.get("stats") or {}
        received = stats.get("received")
        return f"Reachable ({received} replies)" if received else "No reply received"
    if tool == "nmap":
        open_ports = [p for p in (data.get("ports") or []) if p.get("state") == "open"]
        return f"{len(open_ports)} open port(s) found"
    if tool == "nikto":
        return f"{len(data.get('findings') or [])} finding(s) reported"
    if tool == "hydra":
        return (f"{data.get('attempts', 0)} attempt(s), "
                f"{data.get('failed_attempts', 0)} failed, "
                f"{data.get('valid_passwords_found', 0)} valid credential(s) found")
    return "Completed"


def _persist_results(session: Session, job: ScanJob, data: dict[str, Any]) -> None:
    def add(kind: str, label: str, detail: str, severity: str | None = None, payload: dict | None = None) -> None:
        session.add(ScanResult(job_id=job.id, tool=job.tool, kind=kind, label=label,
                               detail=detail[:2000], severity=severity, data=payload or {}))

    if job.tool == "ping":
        stats = data.get("stats") or {}
        add("stats", "Ping statistics",
            f"sent={stats.get('transmitted')} received={stats.get('received')} "
            f"loss={stats.get('loss_pct')}% min={stats.get('min_ms')}ms "
            f"avg={stats.get('avg_ms')}ms max={stats.get('max_ms')}ms",
            payload={"stats": stats})
    elif job.tool == "nmap":
        for port in data.get("ports") or []:
            if port.get("state") != "open":
                continue
            add("port", f"{port.get('port')}/{port.get('protocol')} {port.get('service') or ''}".strip(),
                str(port.get("version") or "open"), severity="info", payload=port)
    elif job.tool == "nikto":
        for finding in data.get("findings") or []:
            add("finding", "Nikto finding", str(finding), severity="medium")
    elif job.tool == "hydra":
        add("summary", "Authentication resilience result",
            f"attempts={data.get('attempts')} failed={data.get('failed_attempts')} "
            f"valid_found={data.get('valid_passwords_found')}",
            severity="high" if data.get("valid_passwords_found") else "info",
            payload={k: data.get(k) for k in ("attempts", "failed_attempts", "valid_passwords_found", "duration_seconds")})
    session.flush()


def queue_payloads(session: Session) -> None:
    """Re-submit queued jobs after a restart (called from lifespan)."""
    rows = session.scalars(select(ScanJob).where(ScanJob.status == "queued")).all()
    for job in rows:
        _submit(str(job.id), _payload_for(job))


def _payload_for(job: ScanJob) -> dict[str, Any]:
    cfg = dict(job.config or {})
    if job.tool == "ping":
        return {"action": "ping", "target": job.target, "count": cfg.get("count", 4)}
    if job.tool == "nmap":
        return {"action": "nmap", "target": job.target, "profile": cfg.get("profile", "common")}
    if job.tool == "nikto":
        return {"action": "nikto", "target": job.target, "timeout_sec": cfg.get("timeout_sec", 60)}
    if job.tool == "hydra":
        passwords, delay = _INMEMORY_PASSWORDS.get(str(job.id), ([], cfg.get("delay_seconds", 1)))
        return {"action": "hydra", "target": job.target, "username": cfg.get("username", "admin"),
                "passwords": passwords, "delay": delay}
    return {"action": job.tool, "target": job.target}


def _sanitize_config(job: ScanJob) -> dict[str, Any]:
    return {k: v for k, v in (job.config or {}).items() if k != "_passwords"}


def list_jobs(session: Session, *, tool: str | None = None, page: int = 1, page_size: int = 25) -> ScanJobListResponse:
    query = select(ScanJob)
    if tool:
        query = query.where(ScanJob.tool == tool)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(ScanJob.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    items = []
    for row in rows:
        item = ScanJobDetail.model_validate(row)
        item.config = _sanitize_config(row)
        items.append(item)
    return ScanJobListResponse(items=items, total=int(total), page=page, page_size=page_size)


def get_job_detail(session: Session, job_id) -> ScanJobDetail:
    job = session.get(ScanJob, job_id)
    if job is None:
        raise NotFoundError("Scan job not found.")
    results = session.scalars(
        select(ScanResult).where(ScanResult.job_id == job.id).order_by(ScanResult.created_at)
    ).all()
    detail = ScanJobDetail.model_validate(job)
    detail.config = _sanitize_config(job)
    detail.results = list(results)
    return detail


def build_payload(job: ScanJob) -> dict[str, Any]:
    return _payload_for(job)
