"""Centralized infrastructure health (WebSocket / Ubuntu SSH / UFW / ...).

One cached probe sweep powers every dashboard status card. Components are
independent: an SSH failure never marks PostgreSQL offline, and UFW inactive
is reported as installed-but-inactive, not offline. Fresh SSH/helper probes
run at most once per ``infrastructure_health_cache_seconds`` (dashboard
polling reuses the cached result), are persisted to ``system_status``, and
emit a WebSocket ``infrastructure_status`` event only when a status actually
changes.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, datetime
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.integrations.ubuntu_firewall.exceptions import (
    FirewallError,
    FirewallErrorCategory,
)
from app.integrations.ubuntu_firewall.firewall_client import (
    UbuntuFirewallClient,
    parse_default_policies,
)
from app.integrations.ubuntu_firewall.ssh_client import UbuntuSSHClient
from app.models.alert import Alert
from app.models.system_status import SystemStatus
from app.schemas.infrastructure import (
    InfrastructureComponentRead,
    InfrastructureHealthRead,
)
from app.services import health_service, wazuh_service
from app.services.realtime_hub import hub

logger = logging.getLogger("air.infrastructure.health")

# SSH error category -> dashboard status. Host-key and configuration problems
# are configuration errors, never "online".
_SSH_STATUS_BY_CATEGORY: dict[FirewallErrorCategory, str] = {
    FirewallErrorCategory.NOT_CONFIGURED: "CONFIG_ERROR",
    FirewallErrorCategory.DISABLED: "CONFIG_ERROR",
    FirewallErrorCategory.HOST_KEY_MISMATCH: "CONFIG_ERROR",
    FirewallErrorCategory.AUTHENTICATION_FAILED: "AUTH_FAILED",
    FirewallErrorCategory.TIMEOUT: "TIMEOUT",
    FirewallErrorCategory.CONNECTION_REFUSED: "OFFLINE",
    FirewallErrorCategory.DNS_ERROR: "OFFLINE",
    FirewallErrorCategory.SSH_ERROR: "OFFLINE",
    FirewallErrorCategory.HELPER_ERROR: "ERROR",
    FirewallErrorCategory.VERIFICATION_FAILED: "ERROR",
    FirewallErrorCategory.INVALID_REQUEST: "CONFIG_ERROR",
}

# Persisted system_status.status has a narrow check constraint.
_PERSISTED_STATUS: dict[str, str] = {
    "ONLINE": "ok",
    "AUTH_FAILED": "unavailable",
    "TIMEOUT": "unavailable",
    "OFFLINE": "unavailable",
    "NOT_INSTALLED": "unavailable",
    "PERMISSION_DENIED": "unavailable",
    "CONFIG_ERROR": "unknown",
    "ERROR": "degraded",
    "UNKNOWN": "unknown",
}

_LOCK = threading.Lock()
_CACHE: tuple[float, InfrastructureHealthRead] | None = None
_PREVIOUS_STATUSES: dict[str, str] = {}
_LAST_SUCCESS: dict[str, datetime] = {}


def ssh_status_for_category(category: FirewallErrorCategory) -> str:
    return _SSH_STATUS_BY_CATEGORY.get(category, "ERROR")


def _component(
    name: str,
    status: str,
    *,
    now: datetime,
    detail: str | None = None,
    latency_ms: float | None = None,
    error: str | None = None,
    **extra: Any,
) -> InfrastructureComponentRead:
    if status == "ONLINE":
        _LAST_SUCCESS[name] = now
    return InfrastructureComponentRead(
        component=name,
        status=status,
        detail=detail,
        latency_ms=round(latency_ms, 1) if latency_ms is not None else None,
        last_checked=now,
        last_success=_LAST_SUCCESS.get(name),
        error=error,
        **extra,
    )


def _probe_ssh(settings: Settings) -> tuple[InfrastructureComponentRead, FirewallError | None]:
    """Real SSH probe: TCP + handshake + pinned host key + auth + hostname."""
    now = datetime.now(UTC)
    host = settings.ubuntu_ssh_host or None
    port = settings.ubuntu_ssh_port
    if not settings.ubuntu_ssh_configured:
        return (
            _component(
                "ubuntu_ssh", "CONFIG_ERROR", now=now,
                detail="Ubuntu SSH is not configured on the control plane.",
                error="not_configured", host=host, port=port,
            ),
            FirewallError(
                "Ubuntu SSH is not configured.",
                category=FirewallErrorCategory.NOT_CONFIGURED,
            ),
        )
    started = time.perf_counter()
    try:
        with UbuntuSSHClient.from_settings(settings) as ssh:
            hostname = ssh.run_hostname()
    except FirewallError as exc:
        latency = (time.perf_counter() - started) * 1000
        return (
            _component(
                "ubuntu_ssh", ssh_status_for_category(exc.category), now=now,
                detail=exc.message, latency_ms=latency,
                error=exc.category.value, host=host, port=port,
            ),
            exc,
        )
    latency = (time.perf_counter() - started) * 1000
    return (
        _component(
            "ubuntu_ssh", "ONLINE", now=now,
            detail="SSH handshake, pinned host key, and authentication verified.",
            latency_ms=latency, host=host, hostname=hostname, port=port,
        ),
        None,
    )


def _classify_ufw_helper_error(exc: FirewallError) -> tuple[str, bool | None, str]:
    """Map a helper failure to (status, installed, firewall_state)."""
    details = exc.details if isinstance(exc.details, dict) else {}
    helper_error = str(details.get("helper_error") or "").lower()
    if "not found" in helper_error or "no such file" in helper_error:
        return "NOT_INSTALLED", False, "NOT_INSTALLED"
    if "permission" in helper_error:
        return "PERMISSION_DENIED", None, "UNKNOWN"
    return "ERROR", None, "UNKNOWN"


def _probe_ufw(
    settings: Settings,
    *,
    ssh_error: FirewallError | None,
    firewall_client: UbuntuFirewallClient | None,
) -> InfrastructureComponentRead:
    now = datetime.now(UTC)
    if not settings.ubuntu_firewall_enabled or not settings.ubuntu_ssh_configured:
        return _component(
            "ufw", "CONFIG_ERROR", now=now,
            detail="Ubuntu firewall integration is not configured.",
            error="not_configured",
        )
    if ssh_error is not None:
        # Monitoring rides on SSH; report unavailable with the SSH reason —
        # never guess the firewall state from a failed connection.
        return _component(
            "ufw", "OFFLINE", now=now,
            detail=f"Monitoring unavailable: {ssh_error.message}",
            error=ssh_error.category.value,
        )
    client = firewall_client or _default_firewall_client(settings)
    started = time.perf_counter()
    try:
        result, rules, active = client.status()
    except FirewallError as exc:
        latency = (time.perf_counter() - started) * 1000
        status, installed, firewall_state = _classify_ufw_helper_error(exc)
        return _component(
            "ufw", status, now=now, detail=exc.message, latency_ms=latency,
            error=exc.category.value, installed=installed,
            firewall_state=firewall_state,
        )
    latency = (time.perf_counter() - started) * 1000
    incoming, outgoing = parse_default_policies(result.message)
    return _component(
        "ufw", "ONLINE", now=now,
        detail="UFW status read via the restricted helper.",
        latency_ms=latency, installed=True, active=active,
        firewall_state="ACTIVE" if active else "INACTIVE",
        default_incoming=incoming, default_outgoing=outgoing,
        rule_count=len(rules),
    )


def _default_firewall_client(settings: Settings) -> UbuntuFirewallClient:
    return UbuntuFirewallClient(
        lambda: UbuntuSSHClient.from_settings(settings)
    )


def _probe_telemetry_source(
    session: Session, component: str, source_type: str, now: datetime
) -> InfrastructureComponentRead:
    try:
        latest = session.scalar(
            select(func.max(Alert.alert_timestamp)).where(
                Alert.source_type == source_type
            )
        )
    except Exception:  # noqa: BLE001 - telemetry probe must never break health
        try:
            session.rollback()
        except Exception:  # noqa: BLE001
            pass
        latest = None
    if latest is None:
        return _component(
            component, "UNKNOWN", now=now,
            detail="No stored events yet.", error="no_data",
        )
    _LAST_SUCCESS[component] = latest
    return InfrastructureComponentRead(
        component=component,
        status="ONLINE",
        detail="Telemetry flowing into the control plane.",
        latency_ms=None,
        last_checked=now,
        last_success=latest,
        error=None,
    )


def _persist(session: Session | None, components: list[InfrastructureComponentRead]) -> None:
    if session is None:
        return
    try:
        for comp in components:
            if comp.component not in {"ubuntu_ssh", "ufw", "websocket", "wazuh"}:
                continue
            details = {
                "dashboard_status": comp.status,
                "detail": comp.detail,
                "error": comp.error,
                "latency_ms": comp.latency_ms,
                "hostname": comp.hostname,
                "host": comp.host,
                "port": comp.port,
                "firewall_state": comp.firewall_state,
                "default_incoming": comp.default_incoming,
                "default_outgoing": comp.default_outgoing,
                "rule_count": comp.rule_count,
                "subscribers": comp.subscribers,
            }
            row = session.scalar(
                select(SystemStatus).where(
                    SystemStatus.component_name == comp.component
                )
            )
            if row is None:
                session.add(SystemStatus(
                    component_name=comp.component,
                    status=_PERSISTED_STATUS.get(comp.status, "unknown"),
                    last_checked=comp.last_checked,
                    details=details,
                ))
            else:
                row.status = _PERSISTED_STATUS.get(comp.status, "unknown")
                row.last_checked = comp.last_checked
                row.details = details
        session.commit()
    except Exception:  # noqa: BLE001 - persistence is best-effort only
        try:
            session.rollback()
        except Exception:  # noqa: BLE001
            pass
        logger.warning("Infrastructure health persistence failed.", exc_info=True)


def _publish_transitions(components: list[InfrastructureComponentRead]) -> None:
    for comp in components:
        if comp.component not in {"ubuntu_ssh", "ufw", "websocket"}:
            continue
        previous = _PREVIOUS_STATUSES.get(comp.component)
        _PREVIOUS_STATUSES[comp.component] = comp.status
        if previous is None or previous == comp.status:
            continue
        try:
            hub.publish_sync({
                "type": "infrastructure_status",
                "channel": "health",
                "component": comp.component,
                "status": comp.status,
                "detail": comp.detail,
                "error": comp.error,
                "last_checked": comp.last_checked.isoformat(),
            })
        except Exception:  # noqa: BLE001 - realtime is best-effort
            logger.debug("Infrastructure transition publish failed.", exc_info=True)


def _build_fresh(
    session: Session | None,
    settings: Settings,
    *,
    firewall_client: UbuntuFirewallClient | None,
    ssh_probe: Callable[[Settings], tuple[InfrastructureComponentRead, FirewallError | None]] | None,
) -> InfrastructureHealthRead:
    now = datetime.now(UTC)
    components: list[InfrastructureComponentRead] = []

    system = health_service.build_system_health()
    db = system.components.get("database")
    components.append(_component(
        "fastapi", "ONLINE", now=now,
        detail=f"{system.service} v{system.version}", latency_ms=0.0,
    ))
    components.append(_component(
        "postgresql",
        "ONLINE" if db and db.status == "ok" else "OFFLINE",
        now=now, detail=(db.detail if db else None),
        latency_ms=db.latency_ms if db else None,
        error=None if db and db.status == "ok" else "unavailable",
    ))

    ws_ready = hub.loop_ready
    components.append(_component(
        "websocket", "ONLINE" if ws_ready else "OFFLINE", now=now,
        detail=(
            "Accepting realtime connections."
            if ws_ready else "Realtime event loop is not bound."
        ),
        error=None if ws_ready else "loop_unbound",
        subscribers=hub.subscriber_count,
    ))

    ssh_component, ssh_error = (ssh_probe or _probe_ssh)(settings)
    components.append(ssh_component)
    components.append(_probe_ufw(
        settings, ssh_error=ssh_error, firewall_client=firewall_client
    ))

    if session is not None:
        components.append(_probe_telemetry_source(session, "suricata", "suricata", now))
        components.append(_probe_telemetry_source(session, "nginx", "nginx", now))

    try:
        wazuh = wazuh_service.build_health(settings)
        wazuh_status = (
            "ONLINE" if wazuh.status == "ok"
            else "CONFIG_ERROR" if wazuh.status == "not_configured"
            else "OFFLINE"
        )
        wazuh_detail = (
            wazuh.manager.detail
            or (f"Manager {wazuh.manager.version}" if wazuh.manager.version else None)
        )
        if wazuh_status == "ONLINE":
            _LAST_SUCCESS["wazuh"] = wazuh.timestamp
        components.append(InfrastructureComponentRead(
            component="wazuh", status=wazuh_status, detail=wazuh_detail,
            latency_ms=wazuh.manager.latency_ms, last_checked=wazuh.timestamp,
            last_success=_LAST_SUCCESS.get("wazuh"),
            error=wazuh.manager.error_category,
        ))
    except Exception:  # noqa: BLE001 - Wazuh probe failure is data, not a 500
        logger.warning("Wazuh infrastructure probe failed.", exc_info=True)
        components.append(_component(
            "wazuh", "ERROR", now=now,
            detail="Wazuh health probe failed.", error="probe_failed",
        ))

    _publish_transitions(components)
    _persist(session, components)
    return InfrastructureHealthRead(
        generated_at=now,
        cache_seconds=settings.infrastructure_health_cache_seconds,
        components=components,
    )


def get_infrastructure_health(
    session: Session | None = None,
    settings: Settings | None = None,
    *,
    force_refresh: bool = False,
    firewall_client: UbuntuFirewallClient | None = None,
    ssh_probe: Callable[[Settings], tuple[InfrastructureComponentRead, FirewallError | None]] | None = None,
) -> InfrastructureHealthRead:
    settings = settings or get_settings()
    global _CACHE
    ttl = settings.infrastructure_health_cache_seconds
    with _LOCK:
        if _CACHE is not None and not force_refresh:
            expires_at, payload = _CACHE
            if time.monotonic() < expires_at:
                return payload
        payload = _build_fresh(
            session, settings,
            firewall_client=firewall_client, ssh_probe=ssh_probe,
        )
        _CACHE = (time.monotonic() + ttl, payload)
        return payload


def reset_infrastructure_health_cache() -> None:
    """Test/setup helper: drop cached probes and transition memory."""
    global _CACHE
    with _LOCK:
        _CACHE = None
        _PREVIOUS_STATUSES.clear()
        _LAST_SUCCESS.clear()
