"""Phase 4 Wazuh integration request/response contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from app.schemas.base import InputModel


class WazuhConnectionStatus(BaseModel):
    configured: bool
    reachable: bool
    latency_ms: float | None = Field(default=None, ge=0)
    version: str | None = None
    detail: str | None = None
    error_category: str | None = None


class WazuhHealthResponse(BaseModel):
    status: Literal["ok", "degraded", "not_configured"]
    manager: WazuhConnectionStatus
    indexer: WazuhConnectionStatus
    alerts_index: str
    last_sync_at: datetime | None = None
    last_sync_status: str | None = None
    timestamp: datetime


class WazuhManagerInfo(BaseModel):
    connected: bool
    version: str | None = None
    revision: str | None = None
    hostname: str | None = None
    type: str | None = None
    cluster_enabled: bool | None = None


class WazuhAgent(BaseModel):
    id: str
    name: str | None = None
    ip: str | None = None
    status: str | None = None
    version: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    os_platform: str | None = None
    last_keep_alive: str | None = None
    groups: list[str] = Field(default_factory=list)
    node_name: str | None = None
    manager: str | None = None


class WazuhAgentList(BaseModel):
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    items: list[WazuhAgent]


class WazuhAlertSummary(BaseModel):
    alert_id: str
    index: str | None = None
    timestamp: datetime
    rule_id: str
    rule_level: int = Field(ge=0, le=15)
    rule_description: str
    severity: Literal["low", "medium", "high", "critical"]
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    manager_name: str | None = None
    decoder_name: str | None = None
    rule_groups: list[str] = Field(default_factory=list)
    source_type: str | None = None
    alert_category: str | None = None
    http_method: str | None = None
    http_status_code: int | None = None
    request_path: str | None = None


class WazuhAlertDetail(WazuhAlertSummary):
    raw_alert: dict[str, Any]


class WazuhAlertSearchResponse(BaseModel):
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    items: list[WazuhAlertSummary]


class WazuhSyncRequest(InputModel):
    lookback_minutes: int | None = Field(default=None, ge=1, le=10080)
    max_alerts: int | None = Field(default=None, ge=1, le=10000)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_window(self) -> "WazuhSyncRequest":
        if (self.since is None) != (self.until is None):
            raise ValueError("Provide both 'since' and 'until', or neither.")
        if self.since is not None and self.until is not None:
            if self.since >= self.until:
                raise ValueError("'since' must precede 'until'.")
            if self.lookback_minutes is not None:
                raise ValueError(
                    "Use either an explicit 'since'/'until' window or 'lookback_minutes'."
                )
        return self


class WazuhTunnelStatus(BaseModel):
    checked_at: datetime
    manager_configured: bool
    manager_port_open: bool | None = None
    indexer_configured: bool
    indexer_port_open: bool | None = None


class WazuhSyncStatusRead(BaseModel):
    """Phase 15 scheduler + tunnel + last-ingestion status (no secrets)."""

    scheduler_enabled_by_config: bool
    scheduler_runtime_enabled: bool
    scheduler_running: bool
    scheduler_leader: bool
    interval_seconds: int = Field(ge=0)
    lookback_minutes: int = Field(ge=0)
    max_alerts_per_sync: int = Field(ge=0)
    retry_base_seconds: int = Field(ge=0)
    retry_max_seconds: int = Field(ge=0)
    tunnel: WazuhTunnelStatus
    last_run_started_at: datetime | None = None
    last_run_finished_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error_category: str | None = None
    last_error_at: datetime | None = None
    consecutive_failures: int = Field(default=0, ge=0)
    next_run_at: datetime | None = None
    last_fetched: int | None = None
    last_created: int | None = None
    last_duplicates: int | None = None
    ingestion_running: bool = False
    ingestion_status: str | None = None
    ingestion_last_successful_sync_at: datetime | None = None
    ingestion_completed_at: datetime | None = None
    ingestion_error_summary: str | None = None


class WazuhSyncStats(BaseModel):
    status: Literal["completed"] = "completed"
    fetched: int = Field(ge=0)
    created: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    skipped_invalid: int = Field(ge=0)
    pages: int = Field(ge=0)
    window_start: datetime
    window_end: datetime
    duration_ms: float = Field(ge=0)
    completed_at: datetime
