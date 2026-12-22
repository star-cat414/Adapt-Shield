"""Host-metrics read orchestration (fail-closed, mirrors firewall health)."""

from datetime import UTC, datetime

from app.core.config import Settings, get_settings
from app.integrations.host_metrics.client import HostMetricsClient
from app.integrations.host_metrics.exceptions import (
    HostMetricsError,
    HostMetricsErrorCategory,
)
from app.schemas.host_metrics import HostMetricsRead


def get_host_metrics(
    client: HostMetricsClient, settings: Settings | None = None
) -> HostMetricsRead:
    settings = settings or get_settings()
    checked_at = datetime.now(UTC)
    if not settings.host_metrics_enabled:
        return HostMetricsRead(
            enabled=False,
            configured=settings.host_metrics_configured,
            available=False,
            checked_at=checked_at,
            error_category=HostMetricsErrorCategory.DISABLED.value,
            detail="Ubuntu host-metrics integration is disabled.",
        )
    if not settings.host_metrics_configured:
        return HostMetricsRead(
            enabled=True,
            configured=False,
            available=False,
            checked_at=checked_at,
            error_category=HostMetricsErrorCategory.NOT_CONFIGURED.value,
            detail="Ubuntu host-metrics SSH connection is not configured.",
        )
    try:
        with client as connected:
            data = connected.get_metrics()
    except HostMetricsError as exc:
        return HostMetricsRead(
            enabled=True,
            configured=True,
            available=False,
            checked_at=checked_at,
            error_category=exc.category.value,
            detail=exc.message,
        )
    return HostMetricsRead(
        enabled=True,
        configured=True,
        available=True,
        checked_at=checked_at,
        detail="Ubuntu host metrics via restricted helper.",
        hostname=data.hostname,
        cpu_percent=data.cpu_percent,
        memory_percent=data.memory_percent,
        memory_total_bytes=data.memory_total_bytes,
        memory_used_bytes=data.memory_used_bytes,
        disk_percent=data.disk_percent,
        disk_total_bytes=data.disk_total_bytes,
        disk_used_bytes=data.disk_used_bytes,
        uptime_seconds=data.uptime_seconds,
        network_interface=data.network_interface,
        network_rx_bytes=data.network_rx_bytes,
        network_tx_bytes=data.network_tx_bytes,
        network_speed_mbps=data.network_speed_mbps,
    )
