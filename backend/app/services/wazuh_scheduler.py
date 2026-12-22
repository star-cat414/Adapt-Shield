"""Lightweight in-process Wazuh synchronization scheduler (Phases 5/15).

No Celery/Redis. Safety properties:

* Off by default: scheduled sync starts only when ``WAZUH_SYNC_ENABLED`` is
  set at boot, or when an authorized admin/operator starts it at runtime
  via ``POST /api/wazuh/sync/start`` (process-local until stop/restart).
* Single instance: the process-global task guard plus a PostgreSQL
  advisory lock held on a dedicated connection — with multiple Uvicorn
  workers only the lock holder schedules (the ingestion lock alone is
  per-process). In the ``testing`` environment the lock is a no-op.
* Overlapping runs are impossible: ``run_ingestion`` holds its own lock
  and raises ``ConflictError``, which the scheduler records as a neutral
  skip (not a failure) and retries on the normal interval.
* Tunnel outages are probed (TCP connect to the configured Manager/Indexer
  local ports) before each run and retried with bounded exponential
  backoff; a successful run resets the failure counter.
* Shutdown: the FastAPI lifespan cancels the tasks and releases the
  advisory lock.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Connection, text

from app.core.config import Settings, get_settings
from app.core.exceptions import ConflictError
from app.db.session import SessionLocal, engine
from app.integrations.wazuh.exceptions import WazuhError
from app.integrations.wazuh.indexer import WazuhIndexerClient
from app.integrations.ubuntu_firewall.firewall_client import UbuntuFirewallClient
from app.services import wazuh_service
from app.services.response_engine import engine as response_engine

logger = logging.getLogger("air.wazuh.scheduler")

_ADVISORY_LOCK_KEY = 727_001

_task: asyncio.Task[None] | None = None
_expiration_task: asyncio.Task[None] | None = None
_leader_connection: Connection | None = None
_state_lock = threading.Lock()


@dataclass
class SyncSchedulerState:
    runtime_enabled: bool = False
    leader: bool = False
    last_run_started_at: datetime | None = None
    last_run_finished_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error_category: str | None = None
    last_error_at: datetime | None = None
    consecutive_failures: int = 0
    next_run_at: datetime | None = None
    last_fetched: int | None = None
    last_created: int | None = None
    last_duplicates: int | None = None
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


_state = SyncSchedulerState()


def _now() -> datetime:
    return datetime.now(UTC)


def _touch() -> None:
    _state.updated_at = _now()


def backoff_delay(settings: Settings, consecutive_failures: int) -> float:
    """Bounded exponential backoff: base * 2^(failures-1), capped at max."""
    if consecutive_failures <= 0:
        return float(settings.wazuh_sync_retry_base_seconds)
    delay = settings.wazuh_sync_retry_base_seconds * (2 ** (consecutive_failures - 1))
    return float(min(delay, settings.wazuh_sync_retry_max_seconds))


# --------------------------------------------------------------------------- #
# Tunnel probe
# --------------------------------------------------------------------------- #


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_tunnel(settings: Settings | None = None) -> dict[str, Any]:
    """TCP-probe the configured Manager/Indexer endpoints (usually the SSH
    tunnel's local ports). No credentials are involved or exposed."""
    settings = settings or get_settings()
    timeout = settings.wazuh_sync_tunnel_probe_timeout_seconds

    def endpoint(url: str, default_port: int) -> tuple[str, int]:
        parsed = urlsplit(url or "")
        return (parsed.hostname or "127.0.0.1", parsed.port or default_port)

    manager_host, manager_port = endpoint(settings.wazuh_manager_url, 55000)
    indexer_host, indexer_port = endpoint(settings.wazuh_indexer_url, 9200)
    manager_configured = settings.wazuh_manager_configured
    indexer_configured = settings.wazuh_indexer_configured
    return {
        "checked_at": _now(),
        "manager_configured": manager_configured,
        "manager_port_open": (
            _port_open(manager_host, manager_port, timeout) if manager_configured else None
        ),
        "indexer_configured": indexer_configured,
        "indexer_port_open": (
            _port_open(indexer_host, indexer_port, timeout) if indexer_configured else None
        ),
    }


# --------------------------------------------------------------------------- #
# Leader lock (PostgreSQL advisory lock on a dedicated connection)
# --------------------------------------------------------------------------- #


def try_advisory_lock(connection: Connection) -> bool:
    result = connection.execute(
        text("SELECT pg_try_advisory_lock(:key)"), {"key": _ADVISORY_LOCK_KEY}
    ).scalar()
    return bool(result)


def release_advisory_lock(connection: Connection) -> None:
    try:
        connection.execute(
            text("SELECT pg_advisory_unlock(:key)"), {"key": _ADVISORY_LOCK_KEY}
        )
    except Exception:  # noqa: BLE001 - closing the connection releases it anyway
        pass


def _acquire_leader(settings: Settings) -> bool:
    global _leader_connection
    if getattr(settings, "environment", None) == "testing":
        return True
    if _leader_connection is not None:
        return True
    try:
        connection = engine.connect()
        if try_advisory_lock(connection):
            _leader_connection = connection
            return True
        connection.close()
        return False
    except Exception:  # noqa: BLE001 - never crash startup on lock issues
        logger.warning("Could not acquire the Wazuh scheduler leader lock.")
        return False


def _release_leader() -> None:
    global _leader_connection
    if _leader_connection is not None:
        release_advisory_lock(_leader_connection)
        try:
            _leader_connection.close()
        except Exception:  # noqa: BLE001
            pass
        _leader_connection = None


# --------------------------------------------------------------------------- #
# One sync attempt (records state; never raises)
# --------------------------------------------------------------------------- #


def _record_failure(category: str) -> None:
    with _state_lock:
        _state.last_error_category = category
        _state.last_error_at = _now()
        _state.consecutive_failures += 1
        _state.last_run_finished_at = _now()
        _touch()


def sync_once_with_state(settings: Settings | None = None) -> str:
    """Run one scheduled sync attempt.

    Returns one of ``success`` / ``failure`` / ``conflict`` / ``tunnel_down``
    / ``not_configured``. Failures are recorded in scheduler state and
    swallowed so the scheduler loop (and the app) never crash.
    """
    settings = settings or get_settings()
    if not settings.wazuh_indexer_configured:
        with _state_lock:
            _state.last_error_category = "not_configured"
            _state.last_error_at = _now()
            _touch()
        return "not_configured"

    with _state_lock:
        _state.last_run_started_at = _now()
        _touch()

    probe = probe_tunnel(settings)
    if probe["indexer_port_open"] is False:
        _record_failure("tunnel_unavailable")
        return "tunnel_down"

    try:
        with SessionLocal() as session:
            with WazuhIndexerClient.from_settings(settings) as client:
                stats = wazuh_service.sync_wazuh_alerts(
                    session, indexer_client=client, trigger="scheduled"
                )
    except ConflictError:
        with _state_lock:
            _state.last_error_category = "already_running"
            _state.last_error_at = _now()
            _state.last_run_finished_at = _now()
            _touch()
        logger.info("Skipped scheduled Wazuh sync because another run is active.")
        return "conflict"
    except WazuhError as exc:
        _record_failure(exc.category.value)
        logger.warning("Scheduled Wazuh sync failed (category=%s).", exc.category.value)
        return "failure"
    except Exception:  # noqa: BLE001 - the scheduler must not crash the app
        _record_failure("internal_error")
        logger.exception("Scheduled Wazuh sync failed unexpectedly.")
        return "failure"

    with _state_lock:
        finished = _now()
        _state.last_run_finished_at = finished
        _state.last_success_at = finished
        _state.last_error_category = None
        _state.consecutive_failures = 0
        _state.last_fetched = stats.fetched
        _state.last_created = stats.created
        _state.last_duplicates = stats.duplicates
        _touch()
    logger.info(
        "Scheduled Wazuh sync completed (fetched=%s created=%s duplicates=%s).",
        stats.fetched, stats.created, stats.duplicates,
    )
    return "success"


# Backwards-compatible alias (older callers/tests used ``_sync_once``).
_sync_once = sync_once_with_state


async def _run_periodically(interval_seconds: int) -> None:
    # First run happens immediately after start so an operator enabling the
    # scheduler (boot or API) sees a cycle promptly; then interval/backoff.
    settings = get_settings()
    while True:
        with _state_lock:
            _state.next_run_at = _now()
            _touch()
        outcome = await asyncio.to_thread(sync_once_with_state, settings)
        if outcome == "success":
            delay = float(interval_seconds)
        elif outcome == "conflict":
            delay = float(interval_seconds)
        else:
            with _state_lock:
                failures = _state.consecutive_failures
            delay = backoff_delay(settings, max(failures, 1))
        with _state_lock:
            _state.next_run_at = _now() + timedelta(seconds=delay)
            _touch()
        await asyncio.sleep(delay)


# --------------------------------------------------------------------------- #
# Expiration sweep (unchanged Phase 9 behavior)
# --------------------------------------------------------------------------- #


async def _run_expiration_periodically(interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        await asyncio.to_thread(_expire_once)


def _expire_once() -> None:
    settings = get_settings()
    if not settings.ubuntu_firewall_enabled:
        return
    try:
        with SessionLocal() as session:
            client = UbuntuFirewallClient.from_settings(settings)
            result = response_engine.expire_blocks(session, client, settings=settings)
            session.commit()
    except Exception:  # noqa: BLE001 - the scheduler must not crash the app
        logger.exception("Scheduled block expiration sweep failed unexpectedly.")
        return
    if result.get("processed"):
        logger.info(
            "Block expiration sweep completed (processed=%s succeeded=%s failed=%s).",
            result["processed"], result["succeeded"], result["failed"],
        )


# --------------------------------------------------------------------------- #
# Lifecycle + runtime control
# --------------------------------------------------------------------------- #


def _start_sync_task_locked(settings: Settings, loop: asyncio.AbstractEventLoop | None = None) -> bool:
    """Caller must hold no lock; returns True if a task is running."""
    global _task
    if _task is not None and not _task.done():
        return True
    if not _acquire_leader(settings):
        with _state_lock:
            _state.leader = False
            _touch()
        logger.warning(
            "Wazuh scheduler leader lock held by another process; not scheduling here."
        )
        return False
    with _state_lock:
        _state.leader = True
        _state.runtime_enabled = True
        _touch()
    _task = (loop or asyncio.get_running_loop()).create_task(
        _run_periodically(settings.wazuh_sync_interval_seconds),
        name="wazuh-sync-scheduler",
    )
    logger.info(
        "Wazuh background sync enabled (interval=%ss, batch=%s, lookback=%sm, "
        "retry_base=%ss, retry_max=%ss, single-instance via advisory lock).",
        settings.wazuh_sync_interval_seconds,
        settings.wazuh_sync_page_size,
        settings.wazuh_sync_lookback_minutes,
        settings.wazuh_sync_retry_base_seconds,
        settings.wazuh_sync_retry_max_seconds,
    )
    return True


async def start_sync_scheduler() -> bool:
    """Runtime-start scheduled sync (API). Returns True if running after."""
    settings = get_settings()
    if not settings.wazuh_indexer_configured:
        logger.warning("Wazuh sync start requested but the Indexer is not configured.")
        return False
    loop = asyncio.get_running_loop()
    return await asyncio.to_thread(_start_sync_task_locked, settings, loop)


async def stop_sync_scheduler() -> None:
    """Runtime-stop scheduled sync (API): cancel task, release leader lock."""
    global _task
    task = _task
    _task = None
    with _state_lock:
        _state.runtime_enabled = False
        _state.next_run_at = None
        _touch()
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    await asyncio.to_thread(_release_leader)
    with _state_lock:
        _state.leader = False
        _touch()


def scheduler_snapshot() -> dict[str, Any]:
    with _state_lock:
        return {
            "runtime_enabled": _state.runtime_enabled,
            "task_running": _task is not None and not _task.done(),
            "leader": _state.leader,
            "last_run_started_at": _state.last_run_started_at,
            "last_run_finished_at": _state.last_run_finished_at,
            "last_success_at": _state.last_success_at,
            "last_error_category": _state.last_error_category,
            "last_error_at": _state.last_error_at,
            "consecutive_failures": _state.consecutive_failures,
            "next_run_at": _state.next_run_at,
            "last_fetched": _state.last_fetched,
            "last_created": _state.last_created,
            "last_duplicates": _state.last_duplicates,
        }


def start_scheduler() -> asyncio.Task[None] | None:
    """Start schedulers once per process when explicitly enabled.

    Wazuh sync starts only with `WAZUH_SYNC_ENABLED`; the Phase 9 expiration
    sweep starts when the firewall integration is enabled. Both are
    single-instance (advisory lock for sync) and never run under testing.
    """
    global _expiration_task
    settings = get_settings()
    if getattr(settings, "environment", None) == "testing":
        return None

    want_sync = bool(getattr(settings, "wazuh_sync_enabled", False))
    if want_sync and not settings.wazuh_indexer_configured:
        logger.warning(
            "WAZUH_SYNC_ENABLED is true but WAZUH_INDEXER_URL is not configured; "
            "background synchronization was not started."
        )
        want_sync = False
    want_expiry = bool(getattr(settings, "ubuntu_firewall_enabled", False))

    if not want_sync and not want_expiry:
        return None

    if want_sync:
        _start_sync_task_locked(settings)
    if want_expiry and (_expiration_task is None or _expiration_task.done()):
        poll = int(getattr(settings, "response_expiration_poll_seconds", 60))
        _expiration_task = asyncio.create_task(
            _run_expiration_periodically(poll),
            name="response-expiration-scheduler",
        )
        logger.info("Block expiration sweep enabled (poll=%ss, single-instance).", poll)

    if _task is not None and not _task.done():
        return _task
    return _expiration_task


async def stop_scheduler() -> None:
    """Lifespan shutdown: stop runtime sync + expiration sweep cleanly."""
    global _expiration_task
    await stop_sync_scheduler()
    task = _expiration_task
    _expiration_task = None
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
