"""IP investigation + local threat-intelligence management (Phase 11).

Everything here is derived from locally observed telemetry (stored alerts,
incidents, response actions) or manual analyst entry. No external provider
is contacted, and private lab addresses are never transmitted anywhere.
"""

from __future__ import annotations

import ipaddress
import math
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import BusinessRuleError, ConflictError, NotFoundError
from app.models.alert import Alert
from app.models.associations import incident_alerts
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.threat_indicator import ThreatIndicator
from app.models.user import User
from app.schemas.investigation import (
    IPInvestigationRead,
    ThreatIndicatorListResponse,
    ThreatIndicatorRead,
    ThreatSyncResult as ThreatIndicatorSyncResult,
    ThreatIndicatorUpdateRequest,
)
from app.services.alert_ingestion.validator import validate_ip
from app.services.alert_service import alert_to_summary
from app.services.audit_service import record_audit
from app.services.dashboard_service import _classify_category
from app.services.incident_service import to_summary as incident_to_summary
from app.services.policy_engine.conditions import protected_reason
from app.services.response_engine.engine import to_action_read

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_HASH_RE = re.compile(r"^[a-f0-9]+$")


def normalize_indicator_value(kind: str, value: str) -> str:
    """Validate + canonicalize an indicator value for its kind."""

    text = (value or "").strip()
    if not text or len(text) > 512:
        raise BusinessRuleError("Indicator value must be 1-512 characters.")
    if any(ord(ch) < 32 for ch in text):
        raise BusinessRuleError("Indicator value contains control characters.")
    if kind == "ip":
        canonical = validate_ip(text)
        if canonical is None:
            raise BusinessRuleError("IP indicator must be a valid IPv4 or IPv6 address.")
        return canonical
    if kind == "domain":
        lowered = text.lower().rstrip(".")
        if not _DOMAIN_RE.fullmatch(lowered):
            raise BusinessRuleError("Domain indicator is not a valid domain name.")
        return lowered
    if kind == "url":
        parts = urlsplit(text)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise BusinessRuleError("URL indicator must be an http(s) URL with a host.")
        if parts.username or parts.password:
            raise BusinessRuleError("URL indicators must not contain credentials.")
        rebuilt = f"{parts.scheme}://{parts.netloc}{parts.path}"
        if parts.query:
            rebuilt += f"?{parts.query}"
        return rebuilt[:512]
    if kind == "hash":
        lowered = text.lower()
        if not _HASH_RE.fullmatch(lowered) or len(lowered) not in {32, 40, 64, 128}:
            raise BusinessRuleError("Hash indicator must be a 32/40/64/128-char hex digest.")
        return lowered
    raise BusinessRuleError("Invalid indicator kind.")


def classify_ip(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_multicast:
        return "multicast"
    if address.is_link_local:
        return "link_local"
    documentation_nets = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]
    if any(address.version == net.version and address in net for net in documentation_nets):
        return "documentation"
    if address.is_private:
        return "private"
    if address.is_reserved:
        return "reserved"
    return "public"


def get_ip_investigation(
    session: Session, *, address: str, settings: Settings | None = None
) -> IPInvestigationRead:
    settings = settings or get_settings()
    canonical = validate_ip(address)
    if canonical is None:
        raise BusinessRuleError("The 'address' parameter must be a valid IPv4 or IPv6 address.")

    alert_count, first_seen, last_seen = session.execute(
        select(
            func.count(Alert.id),
            func.min(Alert.alert_timestamp),
            func.max(Alert.alert_timestamp),
        ).where(Alert.source_ip == canonical)
    ).one()

    category_rows = session.execute(
        select(Alert.source_type, Alert.alert_category, Alert.decoder_name, func.count())
        .where(Alert.source_ip == canonical)
        .group_by(Alert.source_type, Alert.alert_category, Alert.decoder_name)
    ).all()
    category_counts: dict[str, int] = {}
    for source_type, category, decoder, count in category_rows:
        label = _classify_category(source_type, category, decoder)
        category_counts[label] = category_counts.get(label, 0) + int(count)
    categories = [
        {"category": label, "count": count}
        for label, count in sorted(category_counts.items(), key=lambda item: item[1], reverse=True)
    ]

    recent_alerts = session.scalars(
        select(Alert)
        .where(Alert.source_ip == canonical)
        .order_by(Alert.alert_timestamp.desc())
        .limit(20)
    ).all()

    incident_rows = session.execute(
        select(Incident, func.count(incident_alerts.c.alert_id).label("alert_count"))
        .select_from(Incident)
        .outerjoin(incident_alerts, incident_alerts.c.incident_id == Incident.id)
        .where(
            (Incident.source_ip == canonical)
            | (Incident.id.in_(
                select(incident_alerts.c.incident_id)
                .join(Alert, Alert.id == incident_alerts.c.alert_id)
                .where(Alert.source_ip == canonical)
            ))
        )
        .group_by(Incident.id)
        .order_by(Incident.created_at.desc())
        .limit(20)
    ).all()
    related_incidents = [
        incident_to_summary(row[0], alert_count=int(row[1])) for row in incident_rows
    ]

    response_rows = session.scalars(
        select(ResponseAction)
        .where(ResponseAction.target_ip == canonical)
        .order_by(ResponseAction.created_at.desc())
        .limit(20)
    ).all()

    blocked = session.scalar(
        select(BlockedIP).where(
            BlockedIP.ip_address == canonical, BlockedIP.status == "active"
        )
    )

    protection = protected_reason(canonical, settings)
    return IPInvestigationRead(
        ip=canonical,
        classification=classify_ip(canonical),
        is_protected=protection is not None,
        protection_reason=protection,
        alert_count=int(alert_count or 0),
        incident_count=len(related_incidents),
        first_seen=first_seen,
        last_seen=last_seen,
        categories=categories,
        recent_alerts=[alert_to_summary(alert) for alert in recent_alerts],
        related_incidents=related_incidents,
        response_actions=[to_action_read(session, row) for row in response_rows],
        firewall_blocked=blocked is not None,
        firewall_block_expires_at=blocked.expires_at if blocked else None,
        checked_at=datetime.now(UTC),
    )


# --------------------------------------------------------------------------- #
# Threat indicators
# --------------------------------------------------------------------------- #


def _indicator_read(item: ThreatIndicator) -> ThreatIndicatorRead:
    return ThreatIndicatorRead(
        id=item.id,
        kind=item.kind,
        value=item.value,
        category=item.category,
        confidence=item.confidence,
        source=item.source,
        comment=item.comment,
        first_seen=item.first_seen,
        last_seen=item.last_seen,
        created_by_id=item.created_by_id,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


def _audit(
    session: Session,
    *,
    action: str,
    actor: User,
    item: ThreatIndicator,
    ip_address: str | None,
    details: dict[str, Any],
) -> None:
    record_audit(
        session,
        action=action,
        resource_type="threat_indicator",
        resource_id=str(item.id),
        user_id=actor.id,
        ip_address=ip_address,
        details=details,
    )


@dataclass(frozen=True)
class IndicatorFilters:
    kind: str | None = None
    category: str | None = None
    confidence: str | None = None
    search: str | None = None
    page: int = 1
    page_size: int = 20


def list_indicators(session: Session, filters: IndicatorFilters) -> ThreatIndicatorListResponse:
    conditions = []
    if filters.kind:
        conditions.append(ThreatIndicator.kind == filters.kind)
    if filters.category:
        conditions.append(ThreatIndicator.category == filters.category.strip().lower())
    if filters.confidence:
        conditions.append(ThreatIndicator.confidence == filters.confidence)
    if filters.search:
        conditions.append(ThreatIndicator.value.ilike(f"%{filters.search.strip()}%"))
    total = session.scalar(
        select(func.count()).select_from(ThreatIndicator).where(*conditions)
    ) or 0
    rows = session.scalars(
        select(ThreatIndicator)
        .where(*conditions)
        .order_by(ThreatIndicator.last_seen.desc())
        .offset((filters.page - 1) * filters.page_size)
        .limit(filters.page_size)
    ).all()
    return ThreatIndicatorListResponse(
        items=[_indicator_read(row) for row in rows],
        total=int(total),
        page=filters.page,
        page_size=filters.page_size,
        pages=math.ceil(int(total) / filters.page_size) if total else 0,
    )


def create_indicator(
    session: Session,
    *,
    actor: User,
    kind: str,
    value: str,
    category: str,
    confidence: str,
    source: str,
    comment: str | None,
    ip_address: str | None,
) -> ThreatIndicatorRead:
    canonical = normalize_indicator_value(kind, value)
    existing = session.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.kind == kind, ThreatIndicator.value == canonical
        )
    )
    if existing is not None:
        raise ConflictError("An indicator with this kind and value already exists.")
    item = ThreatIndicator(
        kind=kind,
        value=canonical,
        category=(category or "other").strip().lower()[:64] or "other",
        confidence=confidence,
        source=(source or "manual").strip()[:128] or "manual",
        comment=comment.strip() if comment and comment.strip() else None,
        created_by_id=actor.id,
    )
    session.add(item)
    session.flush()
    _audit(
        session, action="threat_indicator.created", actor=actor, item=item,
        ip_address=ip_address,
        details={"kind": kind, "value": canonical, "category": item.category, "confidence": confidence},
    )
    session.flush()
    return _indicator_read(item)


def update_indicator(
    session: Session,
    item: ThreatIndicator,
    *,
    actor: User,
    payload: ThreatIndicatorUpdateRequest,
    ip_address: str | None,
) -> ThreatIndicatorRead:
    supplied = payload.model_fields_set
    changed: list[str] = []
    if "category" in supplied and payload.category is not None:
        item.category = payload.category.strip().lower()[:64] or "other"
        changed.append("category")
    if "confidence" in supplied and payload.confidence is not None:
        item.confidence = payload.confidence
        changed.append("confidence")
    if "source" in supplied and payload.source is not None:
        item.source = payload.source.strip()[:128] or "manual"
        changed.append("source")
    if "comment" in supplied:
        item.comment = payload.comment.strip() if payload.comment and payload.comment.strip() else None
        changed.append("comment")
    session.flush()
    if changed:
        _audit(
            session, action="threat_indicator.updated", actor=actor, item=item,
            ip_address=ip_address, details={"changed_fields": sorted(changed)},
        )
        session.flush()
    return _indicator_read(item)


def delete_indicator(
    session: Session,
    item: ThreatIndicator,
    *,
    actor: User,
    ip_address: str | None,
) -> None:
    _audit(
        session, action="threat_indicator.deleted", actor=actor, item=item,
        ip_address=ip_address,
        details={"kind": item.kind, "value": item.value},
    )
    session.delete(item)
    session.flush()


def get_indicator_or_404(session: Session, indicator_id: uuid.UUID) -> ThreatIndicator:
    item = session.get(ThreatIndicator, indicator_id)
    if item is None:
        raise NotFoundError("Threat indicator not found.")
    return item


def sync_from_alerts(
    session: Session,
    *,
    actor: User,
    ip_address: str | None,
    min_count: int = 3,
    window_days: int = 30,
) -> ThreatIndicatorSyncResult:
    """Derive IP indicators from locally observed alert telemetry."""

    since = datetime.now(UTC) - timedelta(days=window_days)
    grouped = session.execute(
        select(
            Alert.source_ip,
            Alert.source_type,
            Alert.alert_category,
            Alert.decoder_name,
            func.count().label("cnt"),
            func.min(Alert.alert_timestamp).label("first_seen"),
            func.max(Alert.alert_timestamp).label("last_seen"),
        )
        .where(
            Alert.source_ip.is_not(None),
            Alert.alert_timestamp >= since,
        )
        .group_by(Alert.source_ip, Alert.source_type, Alert.alert_category, Alert.decoder_name)
        .having(func.count() >= min_count)
    ).all()

    per_ip: dict[str, dict[str, Any]] = {}
    for ip_value, source_type, category, decoder, count, first_seen, last_seen in grouped:
        ip_text = str(ip_value)
        entry = per_ip.setdefault(
            ip_text,
            {"count": 0, "first_seen": first_seen, "last_seen": last_seen, "label_counts": {}},
        )
        entry["count"] += int(count)
        if first_seen and (entry["first_seen"] is None or first_seen < entry["first_seen"]):
            entry["first_seen"] = first_seen
        if last_seen and (entry["last_seen"] is None or last_seen > entry["last_seen"]):
            entry["last_seen"] = last_seen
        label = _classify_category(source_type, category, decoder).lower()
        entry["label_counts"][label] = entry["label_counts"].get(label, 0) + int(count)

    created = updated = skipped = 0
    for ip_text, entry in per_ip.items():
        canonical = validate_ip(ip_text)
        if canonical is None:
            skipped += 1
            continue
        confidence = "high" if entry["count"] >= 10 else "medium"
        dominant = max(entry["label_counts"], key=entry["label_counts"].get) if entry["label_counts"] else "other"
        category = dominant[:64] if dominant != "other" else "observed"
        existing = session.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.kind == "ip", ThreatIndicator.value == canonical
            )
        )
        if existing is None:
            item = ThreatIndicator(
                kind="ip",
                value=canonical,
                category=category,
                confidence=confidence,
                source="local_telemetry",
                comment=f"Derived from {entry['count']} stored alert(s) in the last {window_days} days.",
                first_seen=entry["first_seen"] or datetime.now(UTC),
                last_seen=entry["last_seen"] or datetime.now(UTC),
                created_by_id=actor.id,
            )
            session.add(item)
            created += 1
        else:
            if entry["first_seen"] and entry["first_seen"] < existing.first_seen:
                existing.first_seen = entry["first_seen"]
            if entry["last_seen"] and entry["last_seen"] > existing.last_seen:
                existing.last_seen = entry["last_seen"]
            if existing.source == "local_telemetry":
                existing.category = category
                existing.confidence = confidence
            updated += 1
        session.flush()

    record_audit(
        session,
        action="threat_intel.synced",
        resource_type="threat_indicator",
        resource_id="local_telemetry",
        user_id=actor.id,
        ip_address=ip_address,
        details={"created": created, "updated": updated, "skipped": skipped},
    )
    session.flush()
    return ThreatIndicatorSyncResult(created=created, updated=updated, skipped=skipped)
