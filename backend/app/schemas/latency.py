"""Latency response-time monitoring contracts (Phase 20)."""

from datetime import datetime
from typing import Any

from pydantic import Field

from app.schemas.base import ORMModel


class LatencyPoint(ORMModel):
    measured_at: datetime
    response_ms: float | None = None
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    packet_loss_pct: float | None = None
    ttfb_ms: float | None = None
    http_status_code: int | None = None
    available: bool


class TargetLatency(ORMModel):
    target_key: str
    target: str
    probe_type: str
    available: bool
    response_ms: float | None = None
    avg_ms: float | None = None
    min_ms: float | None = None
    max_ms: float | None = None
    packet_loss_pct: float | None = None
    http_status_code: int | None = None
    ttfb_ms: float | None = None
    dns_ms: float | None = None
    connect_ms: float | None = None
    tls_ms: float | None = None
    error: str | None = None
    measured_at: datetime | None = None
    status: str  # Excellent/Good/Moderate/Slow/Critical/Offline/Unknown


class LatencySummary(ORMModel):
    target_key: str
    target: str
    probe_type: str
    samples: int = 0
    availability_pct: float | None = None
    avg_response_ms: float | None = None
    min_response_ms: float | None = None
    max_response_ms: float | None = None
    last_success_at: datetime | None = None
    last_failure_at: datetime | None = None
    current_status: str = "Unknown"


class LatencyOverview(ORMModel):
    generated_at: datetime
    interval_seconds: int
    worker_status: str  # ok | disabled | error
    worker_last_run_at: datetime | None = None
    targets: list[TargetLatency] = Field(default_factory=list)
    summaries: list[LatencySummary] = Field(default_factory=list)
    series: dict[str, list[LatencyPoint]] = Field(default_factory=dict)
    series_meta: dict[str, Any] = Field(default_factory=dict)
