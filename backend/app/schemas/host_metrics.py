"""Host-metrics contracts (Ubuntu CPU/memory/disk/uptime/network)."""

from datetime import datetime

from app.schemas.base import ORMModel


class HostMetricsRead(ORMModel):
    enabled: bool
    configured: bool
    available: bool
    checked_at: datetime
    detail: str | None = None
    error_category: str | None = None
    hostname: str | None = None
    cpu_percent: float | None = None
    memory_percent: float | None = None
    memory_total_bytes: int | None = None
    memory_used_bytes: int | None = None
    disk_percent: float | None = None
    disk_total_bytes: int | None = None
    disk_used_bytes: int | None = None
    uptime_seconds: float | None = None
    network_interface: str | None = None
    network_rx_bytes: int | None = None
    network_tx_bytes: int | None = None
    network_speed_mbps: int | None = None
