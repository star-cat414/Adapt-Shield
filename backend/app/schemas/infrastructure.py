"""Centralized infrastructure health contracts.

One independent status per component (fastapi, postgresql, websocket,
ubuntu_ssh, ufw, suricata, nginx, wazuh). Statuses are real probe outcomes —
never hardcoded ONLINE. Optional fields are component-specific and simply
absent (null) when a probe cannot provide them; credentials and raw remote
output never appear here.
"""

from datetime import datetime

from app.schemas.base import ORMModel


class InfrastructureComponentRead(ORMModel):
    component: str
    status: str
    detail: str | None = None
    latency_ms: float | None = None
    last_checked: datetime
    last_success: datetime | None = None
    error: str | None = None
    # Ubuntu SSH specifics.
    host: str | None = None
    hostname: str | None = None
    port: int | None = None
    # UFW specifics.
    installed: bool | None = None
    active: bool | None = None
    firewall_state: str | None = None
    default_incoming: str | None = None
    default_outgoing: str | None = None
    rule_count: int | None = None
    # WebSocket specifics.
    subscribers: int | None = None


class InfrastructureHealthRead(ORMModel):
    generated_at: datetime
    cache_seconds: int
    components: list[InfrastructureComponentRead]
