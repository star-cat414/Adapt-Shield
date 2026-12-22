"""Response-time monitoring service (Phase 20).

One background worker collects real ICMP + HTTP measurements on a fixed
interval, persists them, publishes each measurement to the realtime hub,
and raises deduplicated in-app + Telegram alerts on threshold breaches
with a configurable cooldown. Reads are simple indexed queries over
``latency_measurements``; nothing here fabricates values — a cycle that
cannot run leaves a visible gap instead of invented rows.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.permissions import Permission
from app.db.session import SessionLocal
from app.models.latency_measurement import LatencyMeasurement
from app.schemas.latency import (
    LatencyOverview,
    LatencyPoint,
    LatencySummary,
    TargetLatency,
)
from app.services import latency_probes, notification_service
from app.services.network_service import _resolve_kali_ip
from app.services.realtime_hub import hub

logger = logging.getLogger("air.latency.service")

_STATE_LOCK = threading.Lock()
worker_state: dict[str, Any] = {
    "status": "idle",
    "last_run_at": None,
    "last_error": None,
    "consecutive_failures": 0,
}
_alert_state: dict[str, float] = {}  # (target_key, kind) -> monotonic ts


def classify_status(available: bool, response_ms: float | None, settings: Settings | None = None) -> str:
    if not available:
        return "Offline"
    if response_ms is None:
        return "Unknown"
    settings = settings or get_settings()
    if response_ms <= 50:
        return "Excellent"
    if response_ms <= 100:
        return "Good"
    if response_ms <= settings.latency_slow_threshold_ms:
        return "Moderate"
    if response_ms <= settings.latency_critical_threshold_ms:
        return "Slow"
    return "Critical"


def _targets(settings: Settings) -> list[tuple[str, str, str, str]]:
    """(key, label, probe_type, address_or_url) — allow-list only."""
    ubuntu = (settings.ubuntu_ssh_host or "").strip() or "127.0.0.1"
    specs: list[tuple[str, str, str, str]] = [
        ("ubuntu-icmp", "Ubuntu server (ICMP)", "icmp", ubuntu),
        ("school-http", "School portal (HTTP)", "http", f"http://{ubuntu}/"),
        ("school-health", "School portal /health (HTTP)", "http", f"http://{ubuntu}/health"),
        ("fastapi-http", "FastAPI backend (HTTP)", "http", "http://127.0.0.1:8000/api/system/health"),
        ("postgres-tcp", "PostgreSQL (TCP 5432)", "tcp", "127.0.0.1:5432"),
    ]
    kali_ip = _resolve_kali_ip(settings)
    if kali_ip:
        specs.append(("kali-icmp", "Kali testing host (ICMP)", "icmp", kali_ip))
    for pair in (settings.latency_extra_targets or "").split(","):
        pair = pair.strip()
        if "=" not in pair:
            continue
        key, _, address = pair.partition("=")
        key, address = key.strip(), address.strip()
        if key and address:
            probe = "http" if address.startswith(("http://", "https://")) else "icmp"
            specs.append((key, f"{key} ({probe.upper()})", probe, address))
    return specs


def _run_cycle(settings: Settings) -> dict[str, Any]:
    """Execute one probe cycle and persist every measurement."""
    now = datetime.now(UTC)
    rows: list[LatencyMeasurement] = []
    events: list[dict[str, Any]] = []
    for key, label, probe_type, address in _targets(settings):
        row = LatencyMeasurement(target_key=key, target=label, probe_type=probe_type,
                                 available=False, measured_at=now)
        if probe_type == "icmp":
            result = latency_probes.run_ping(address, settings.latency_ping_count,
                                              timeout_per_reply=settings.latency_probe_timeout_seconds)
            if result is None:
                row.error = "ping execution failed or unparseable output"
            else:
                row.packets_sent = result.sent
                row.packets_received = result.received
                row.packet_loss_pct = result.loss_pct
                row.min_ms, row.avg_ms, row.max_ms = result.min_ms, result.avg_ms, result.max_ms
                row.available = result.received > 0
                row.response_ms = result.avg_ms
                if not row.available:
                    row.error = f"100% packet loss ({result.sent} sent, 0 received)"
        elif probe_type in ("http", "https"):
            timing = latency_probes.probe_http(address, timeout=max(2.0, settings.latency_probe_timeout_seconds + 2.0))
            row.available = timing.available
            row.response_ms = timing.total_ms
            row.ttfb_ms = timing.ttfb_ms
            row.dns_ms = timing.dns_ms
            row.connect_ms = timing.connect_ms
            row.tls_ms = timing.tls_ms
            row.http_status_code = timing.status_code
            row.error = timing.error
        else:  # tcp
            host, _, port_text = address.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                port = 5432
            ok, ms, error = latency_probes.probe_tcp(host or address, port,
                                                    timeout=settings.latency_probe_timeout_seconds)
            row.available = ok
            row.response_ms = ms
            row.error = error
        rows.append(row)
        status = classify_status(row.available, row.response_ms, settings)
        events.append({
            "type": "latency_measurement",
            "channel": "health",
            "target_key": key,
            "target": label,
            "probe_type": probe_type,
            "available": row.available,
            "response_ms": row.response_ms,
            "avg_ms": row.avg_ms,
            "packet_loss_pct": row.packet_loss_pct,
            "http_status_code": row.http_status_code,
            "ttfb_ms": row.ttfb_ms,
            "status": status,
            "error": row.error,
            "measured_at": now.isoformat(),
        })

    try:
        with SessionLocal() as session:
            session.add_all(rows)
            session.commit()
    except Exception:  # noqa: BLE001 - persistence failure must not kill the worker
        logger.exception("Latency cycle persistence failed; publishing live values only.")

    for event in events:
        hub.publish_sync(event)
    _maybe_alert(events, settings)
    return {"measured_at": now.isoformat(), "targets": len(rows)}


def _alert_kind(event: dict[str, Any], settings: Settings) -> tuple[str, str, str] | None:
    status = event.get("status")
    loss = event.get("packet_loss_pct")
    if not event.get("available"):
        return ("unavailable", "high",
                f"{event['target']} is unreachable (probe failed).")
    if isinstance(loss, (int, float)) and loss >= settings.latency_packet_loss_threshold_pct:
        return ("packet_loss", "high",
                f"{event['target']} packet loss {loss:.0f}% exceeds the "
                f"{settings.latency_packet_loss_threshold_pct:.0f}% threshold.")
    if status in {"Slow", "Critical"}:
        severity = "critical" if status == "Critical" else "high"
        return ("slow", severity,
                f"{event['target']} response time {event.get('response_ms')} ms "
                f"is {status.lower()} (thresholds: slow >{settings.latency_slow_threshold_ms:.0f} ms, "
                f"critical >{settings.latency_critical_threshold_ms:.0f} ms).")
    return None


def _maybe_alert(events: list[dict[str, Any]], settings: Settings) -> None:
    now_mono = time.monotonic()
    fired: list[tuple[str, dict[str, Any], str, str]] = []
    for event in events:
        detected = _alert_kind(event, settings)
        if not detected:
            continue
        kind, severity, description = detected
        dedupe = f"latency:{event['target_key']}:{kind}"
        last = _alert_state.get(dedupe, 0.0)
        if settings.latency_alert_cooldown_seconds > 0 and now_mono - last < settings.latency_alert_cooldown_seconds:
            continue
        _alert_state[dedupe] = now_mono
        fired.append((severity, event, description, dedupe))
    if not fired:
        return
    try:
        with SessionLocal() as session:
            for severity, event, description, dedupe in fired:
                notification_service.notify_safely(
                    session,
                    settings=settings,
                    event_type="latency.threshold_breached",
                    category="latency",
                    severity=severity,
                    title=f"{event['target']} response-time alert",
                    description=description,
                    dedupe_key=dedupe,
                    related_entity_type="latency_target",
                    related_entity_id=str(event["target_key"]),
                    permission=Permission.ALERTS_READ,
                    exclude_user_ids=[],
                )
                notification_service.deliver_telegram_event(
                    session,
                    dedupe_key=dedupe,
                    title=f"Latency alert: {event['target']}",
                    description=description,
                    severity=severity,
                    settings=settings,
                )
            session.commit()
    except Exception:  # noqa: BLE001 - alerting must never kill the worker
        logger.exception("Latency alert delivery failed.")


def get_overview(session: Session, *, hours: float = 168, settings: Settings | None = None) -> LatencyOverview:
    settings = settings or get_settings()
    since = datetime.now(UTC) - timedelta(hours=hours)
    # Latest per target (portable, indexed by (target_key, measured_at)).
    targets: list[TargetLatency] = []
    summaries: list[LatencySummary] = []
    series: dict[str, list[LatencyPoint]] = {}
    series_meta: dict[str, Any] = {}
    for key, label, probe_type, _address in _targets(settings):
        latest = session.scalar(
            select(LatencyMeasurement)
            .where(LatencyMeasurement.target_key == key)
            .order_by(LatencyMeasurement.measured_at.desc())
            .limit(1)
        )
        if latest is not None:
            targets.append(TargetLatency(
                target_key=key, target=latest.target, probe_type=latest.probe_type,
                available=latest.available, response_ms=latest.response_ms,
                avg_ms=latest.avg_ms, min_ms=latest.min_ms, max_ms=latest.max_ms,
                packet_loss_pct=latest.packet_loss_pct,
                http_status_code=latest.http_status_code, ttfb_ms=latest.ttfb_ms,
                dns_ms=latest.dns_ms, connect_ms=latest.connect_ms, tls_ms=latest.tls_ms,
                error=latest.error, measured_at=latest.measured_at,
                status=classify_status(latest.available, latest.response_ms or latest.avg_ms, settings),
            ))
        else:
            targets.append(TargetLatency(
                target_key=key, target=label, probe_type=probe_type, available=False,
                status="Unknown",
            ))

        total, ok_count, avg_resp, min_resp, max_resp, last_ok, last_bad = session.execute(
            select(
                func.count(LatencyMeasurement.id),
                func.count(LatencyMeasurement.id).filter(LatencyMeasurement.available.is_(True)),
                func.avg(LatencyMeasurement.response_ms),
                func.min(LatencyMeasurement.response_ms),
                func.max(LatencyMeasurement.response_ms),
                func.max(LatencyMeasurement.measured_at).filter(LatencyMeasurement.available.is_(True)),
                func.max(LatencyMeasurement.measured_at).filter(LatencyMeasurement.available.is_(False)),
            ).where(LatencyMeasurement.target_key == key, LatencyMeasurement.measured_at >= since)
        ).one()
        summaries.append(LatencySummary(
            target_key=key, target=label, probe_type=probe_type, samples=int(total or 0),
            availability_pct=round((ok_count or 0) * 100 / total, 1) if total else None,
            avg_response_ms=round(float(avg_resp), 2) if avg_resp is not None else None,
            min_response_ms=round(float(min_resp), 2) if min_resp is not None else None,
            max_response_ms=round(float(max_resp), 2) if max_resp is not None else None,
            last_success_at=last_ok, last_failure_at=last_bad,
            current_status=targets[-1].status,
        ))

        points = session.scalars(
            select(LatencyMeasurement)
            .where(LatencyMeasurement.target_key == key, LatencyMeasurement.measured_at >= since)
            .order_by(LatencyMeasurement.measured_at)
            .limit(600)
        ).all()
        series[key] = [
            LatencyPoint(
                measured_at=row.measured_at, response_ms=row.response_ms,
                avg_ms=row.avg_ms, min_ms=row.min_ms, max_ms=row.max_ms,
                packet_loss_pct=row.packet_loss_pct, ttfb_ms=row.ttfb_ms,
                http_status_code=row.http_status_code, available=row.available,
            )
            for row in points
        ]

    with _STATE_LOCK:
        worker_status = "disabled" if not settings.latency_monitoring_enabled else str(worker_state["status"])
        last_run = worker_state["last_run_at"]
    return LatencyOverview(
        generated_at=datetime.now(UTC),
        interval_seconds=settings.latency_interval_seconds,
        worker_status=worker_status,
        worker_last_run_at=last_run,
        targets=targets,
        summaries=summaries,
        series=series,
        series_meta={
            "slow_threshold_ms": settings.latency_slow_threshold_ms,
            "critical_threshold_ms": settings.latency_critical_threshold_ms,
            "range_hours": hours,
        },
    )


def get_history(session: Session, *, hours: float = 24, target_key: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    query = select(LatencyMeasurement).where(LatencyMeasurement.measured_at >= since)
    if target_key:
        query = query.where(LatencyMeasurement.target_key == target_key)
    rows = session.scalars(query.order_by(LatencyMeasurement.measured_at.desc()).limit(limit)).all()
    return [
        {
            "id": str(row.id), "target_key": row.target_key, "target": row.target,
            "probe_type": row.probe_type, "available": row.available,
            "response_ms": row.response_ms, "avg_ms": row.avg_ms,
            "min_ms": row.min_ms, "max_ms": row.max_ms,
            "packet_loss_pct": row.packet_loss_pct,
            "http_status_code": row.http_status_code, "ttfb_ms": row.ttfb_ms,
            "dns_ms": row.dns_ms, "connect_ms": row.connect_ms, "tls_ms": row.tls_ms,
            "error": row.error,
            "measured_at": row.measured_at.isoformat() if row.measured_at else None,
            "status": classify_status(row.available, row.response_ms or row.avg_ms),
        }
        for row in rows
    ]


async def _run_periodically(interval_seconds: int) -> None:
    settings = get_settings()
    while True:
        try:
            result = await asyncio.to_thread(_run_cycle, settings)
            with _STATE_LOCK:
                worker_state.update({
                    "status": "ok",
                    "last_run_at": datetime.now(UTC),
                    "last_error": None,
                    "consecutive_failures": 0,
                })
            logger.debug("Latency cycle complete: %s", result)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - worker must survive any failure
            with _STATE_LOCK:
                worker_state["status"] = "error"
                worker_state["last_error"] = "cycle failed (see backend logs)"
                worker_state["consecutive_failures"] = int(worker_state["consecutive_failures"]) + 1
            logger.exception("Latency monitoring cycle failed unexpectedly.")
        await asyncio.sleep(interval_seconds)


_latency_task: asyncio.Task[None] | None = None


def start_latency_worker() -> asyncio.Task[None] | None:
    global _latency_task
    settings = get_settings()
    if getattr(settings, "environment", None) == "testing":
        return None
    if not settings.latency_monitoring_enabled:
        with _STATE_LOCK:
            worker_state["status"] = "disabled"
        logger.info("Latency monitoring disabled by configuration.")
        return None
    if _latency_task is not None and not _latency_task.done():
        return _latency_task
    _latency_task = asyncio.create_task(
        _run_periodically(settings.latency_interval_seconds),
        name="latency-monitor",
    )
    logger.info("Latency monitoring enabled (interval=%ss).", settings.latency_interval_seconds)
    return _latency_task


async def stop_latency_worker() -> None:
    global _latency_task
    task = _latency_task
    _latency_task = None
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
