"""Persisted response-mode configuration.

Stored in the existing `system_status` table (component
`response-engine`, details JSON). The system always starts in `dry_run`:
with no stored row the effective mode is dry-run, and AUTO_BLOCK is only
ever entered through an explicit administrator API call.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.enums import ResponseMode
from app.models.system_status import SystemStatus
from app.models.user import User
from app.services.audit_service import record_audit

COMPONENT = "response-engine"


@dataclass
class ResponseConfig:
    mode: str = ResponseMode.DRY_RUN.value
    updated_by_id: uuid.UUID | None = None
    updated_at: datetime | None = None

    @property
    def auto_block_enabled(self) -> bool:
        return self.mode == ResponseMode.AUTO_BLOCK.value


def get_config(session: Session) -> ResponseConfig:
    row = session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == COMPONENT)
    )
    if row is None or not isinstance(row.details, dict):
        return ResponseConfig()
    mode = row.details.get("mode")
    if mode not in {item.value for item in ResponseMode}:
        return ResponseConfig()
    updated_by = row.details.get("updated_by_id")
    return ResponseConfig(
        mode=str(mode),
        updated_by_id=uuid.UUID(str(updated_by)) if updated_by else None,
        updated_at=row.updated_at,
    )


def set_mode(
    session: Session,
    *,
    mode: str,
    actor: User,
    ip_address: str | None,
) -> ResponseConfig:
    now = datetime.now(UTC)
    details = {
        "mode": mode,
        "updated_by_id": str(actor.id),
        "updated_at": now.isoformat(),
    }
    row = session.scalar(
        select(SystemStatus).where(SystemStatus.component_name == COMPONENT)
    )
    if row is None:
        row = SystemStatus(
            component_name=COMPONENT,
            status="ok",
            last_checked=now,
            details=details,
        )
        session.add(row)
    else:
        row.status = "ok"
        row.last_checked = now
        row.details = details
    session.flush()
    record_audit(
        session,
        action="response.config_changed",
        resource_type="response_config",
        resource_id=COMPONENT,
        user_id=actor.id,
        ip_address=ip_address,
        details={"mode": mode},
    )
    session.flush()
    return ResponseConfig(mode=mode, updated_by_id=actor.id, updated_at=now)


def execution_gate(settings: Settings, config: ResponseConfig) -> tuple[bool, str | None]:
    """Phase 8 environment gates that must all allow execution."""

    if not settings.ubuntu_firewall_enabled:
        return False, "firewall integration is disabled"
    if not settings.ubuntu_ssh_configured:
        return False, "Ubuntu SSH connection is not configured"
    if settings.ubuntu_firewall_dry_run:
        return False, "backend dry-run is enabled"
    return True, None
