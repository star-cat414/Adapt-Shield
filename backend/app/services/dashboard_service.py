"""Dashboard aggregation queries (Phase 10, read-only).

All statistics are computed with SQL aggregation over stored alerts,
incidents, blocked IPs and response actions for a rolling window
(24h / 7d / 30d). Nothing is fabricated: empty ranges return zeroes and
empty series.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnExpressionArgument, func, literal, select
from sqlalchemy.orm import Session

from app.core.exceptions import BusinessRuleError
from app.integrations.wazuh.normalization import severity_for_level
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.dashboard import (
    AuditLogListResponse,
    AuditLogRead,
    DashboardCategoryCount,
    DashboardOverviewRead,
    DashboardResponseBucket,
    DashboardSourceBucket,
    DashboardTimeBucket,
    DashboardTopIp,
)

ALLOWED_RANGES = (0.25, 1, 24, 168, 720, 8760)
_PENDING_STATUSES = ("pending", "pending_approval", "approved", "executing", "unblock_pending")


def _floor(value: datetime, *, granularity: str) -> datetime:
    if granularity == "quarter":
        return value.replace(minute=(value.minute // 15) * 15, second=0, microsecond=0)
    if granularity == "hour":
        return value.replace(minute=0, second=0, microsecond=0)
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


def _classify_category(source_type: str | None, category: str | None, decoder: str | None) -> str:
    haystack = " ".join(
        part.lower() for part in (source_type, category, decoder) if part
    )
    if source_type == "suricata" or "suricata" in haystack:
        return "Suricata"
    if source_type == "nginx" or "nginx" in haystack:
        return "Nginx / Web"
    if any(token in haystack for token in ("brute", "authentication", "password", "login", "sshd", "pam")):
        return "Authentication / Brute Force"
    if any(token in haystack for token in ("scan", "nmap", "port")):
        return "Port Scanning"
    if any(token in haystack for token in ("web", "http", "url", "xss", "sqli", "wordpress")):
        return "Web Attacks"
    if any(token in haystack for token in ("malware", "virus", "trojan")):
        return "Malware"
    return "Other"


def get_overview(session: Session, *, range_hours: float = 24) -> DashboardOverviewRead:
    if range_hours not in ALLOWED_RANGES:
        raise BusinessRuleError("range_hours must be one of 0.25, 1, 24, 168, 720, or 8760.")
    now = datetime.now(UTC)
    start = now - timedelta(hours=range_hours)
    previous_start = start - timedelta(hours=range_hours)
    granularity = "quarter" if range_hours <= 1 else "hour" if range_hours <= 48 else "day"
    trunc = {"quarter": "minute", "hour": "hour", "day": "day"}[granularity]
    step = {
        "quarter": timedelta(minutes=15),
        "hour": timedelta(hours=1),
        "day": timedelta(days=1),
    }[granularity]

    # --- alerts: totals + trend -------------------------------------------
    alerts_total = session.scalar(
        select(func.count()).select_from(Alert).where(Alert.alert_timestamp >= start)
    ) or 0
    previous_total = session.scalar(
        select(func.count()).select_from(Alert).where(
            Alert.alert_timestamp >= previous_start, Alert.alert_timestamp < start
        )
    ) or 0
    trend_pct = (
        round((int(alerts_total) - int(previous_total)) / int(previous_total) * 100, 1)
        if previous_total
        else None
    )

    # --- alerts: time series + severity distribution ------------------------
    alert_bucket = func.date_trunc(literal(trunc), Alert.alert_timestamp)
    grouped = session.execute(
        select(alert_bucket, Alert.rule_level, func.count())
        .where(Alert.alert_timestamp >= start)
        .group_by(alert_bucket, Alert.rule_level)
    ).all()

    buckets: dict[datetime, DashboardTimeBucket] = {}
    cursor = _floor(start, granularity=granularity)
    while cursor <= now:
        buckets[cursor] = DashboardTimeBucket(
            bucket=cursor, total=0, critical=0, high=0, medium=0, low=0
        )
        cursor += step
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for bucket_value, level, count in grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, granularity=granularity)
        entry = buckets.setdefault(
            key, DashboardTimeBucket(bucket=key, total=0, critical=0, high=0, medium=0, low=0)
        )
        severity = severity_for_level(int(level))
        setattr(entry, severity, getattr(entry, severity) + int(count))
        entry.total += int(count)
        severity_counts[severity] += int(count)
    timeseries = [buckets[key] for key in sorted(buckets)]

    # --- source split over time (Overview network-vs-web line chart)---------
    # Suricata rows are network. Nginx rows are web. Wazuh rows are split by
    # the same broad classifier used for category totals, so web-decoder
    # events are not double-counted or lost.
    source_grouped = session.execute(
        select(alert_bucket, Alert.source_type, Alert.alert_category, Alert.decoder_name, func.count())
        .where(Alert.alert_timestamp >= start)
        .group_by(alert_bucket, Alert.source_type, Alert.alert_category, Alert.decoder_name)
    ).all()
    source_buckets: dict[datetime, DashboardSourceBucket] = {}
    cursor = _floor(start, granularity=granularity)
    while cursor <= now:
        source_buckets[cursor] = DashboardSourceBucket(bucket=cursor, network=0, web=0, other=0)
        cursor += step
    for bucket_value, source_type, category, decoder, count in source_grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, granularity=granularity)
        entry = source_buckets.setdefault(
            key, DashboardSourceBucket(bucket=key, network=0, web=0, other=0)
        )
        label = _classify_category(source_type, category, decoder)
        if label == "Suricata":
            entry.network += int(count)
        elif label in {"Nginx / Web", "Web Attacks"}:
            entry.web += int(count)
        else:
            entry.other += int(count)

    top_ip_rows = session.execute(
        select(Alert.source_ip, func.count())
        .where(Alert.alert_timestamp >= start, Alert.source_ip.is_not(None))
        .group_by(Alert.source_ip)
        .order_by(func.count().desc())
        .limit(8)
    ).all()
    top_source_ips = [
        DashboardTopIp(source_ip=str(ip_value), count=int(count))
        for ip_value, count in top_ip_rows
        if ip_value is not None
    ]

    # --- attack categories ---------------------------------------------------
    category_rows = session.execute(
        select(Alert.source_type, Alert.alert_category, Alert.decoder_name, func.count())
        .where(Alert.alert_timestamp >= start)
        .group_by(Alert.source_type, Alert.alert_category, Alert.decoder_name)
    ).all()
    category_counts: dict[str, int] = {}
    for source_type, category, decoder, count in category_rows:
        label = _classify_category(source_type, category, decoder)
        category_counts[label] = category_counts.get(label, 0) + int(count)
    categories = [
        DashboardCategoryCount(category=label, count=count)
        for label, count in sorted(category_counts.items(), key=lambda item: item[1], reverse=True)[:8]
    ]

    # --- incidents -------------------------------------------------------------
    status_counts = dict(
        session.execute(select(Incident.status, func.count()).group_by(Incident.status)).all()
    )
    incidents_total = sum(int(v) for v in status_counts.values())
    incidents_active = sum(int(status_counts.get(s, 0)) for s in ("new", "open", "investigating"))

    # --- firewall / responses ---------------------------------------------------
    blocked_active = session.scalar(
        select(func.count()).select_from(BlockedIP).where(BlockedIP.status == "active")
    ) or 0
    pending_approvals = session.scalar(
        select(func.count()).select_from(ResponseAction).where(
            ResponseAction.action_type == "policy_evaluation",
            ResponseAction.execution_status == "pending_approval",
        )
    ) or 0

    response_bucket = func.date_trunc(literal(trunc), ResponseAction.created_at)
    response_grouped = session.execute(
        select(
            response_bucket,
            ResponseAction.execution_status,
            func.count(),
        )
        .where(
            ResponseAction.action_type.in_(["block_ip", "unblock_ip"]),
            ResponseAction.created_at >= start,
        )
        .group_by(response_bucket, ResponseAction.execution_status)
    ).all()
    activity: dict[datetime, DashboardResponseBucket] = {}
    cursor = _floor(start, granularity=granularity)
    while cursor <= now:
        activity[cursor] = DashboardResponseBucket(
            bucket=cursor, succeeded=0, failed=0, simulated=0, pending=0
        )
        cursor += step
    resp_succeeded = resp_failed = resp_simulated = 0
    for bucket_value, status, count in response_grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, granularity=granularity)
        entry = activity.setdefault(
            key,
            DashboardResponseBucket(bucket=key, succeeded=0, failed=0, simulated=0, pending=0),
        )
        amount = int(count)
        if status == "succeeded":
            entry.succeeded += amount
            resp_succeeded += amount
        elif status == "failed":
            entry.failed += amount
            resp_failed += amount
        elif status == "skipped":
            entry.simulated += amount
            resp_simulated += amount
        elif status in _PENDING_STATUSES:
            entry.pending += amount

    return DashboardOverviewRead(
        range_hours=range_hours,
        generated_at=now,
        alerts_total=int(alerts_total),
        alerts_previous_total=int(previous_total),
        alerts_trend_pct=trend_pct,
        severity_counts=severity_counts,
        timeseries=timeseries,
        categories=categories,
        incidents_total=int(incidents_total),
        incidents_active=int(incidents_active),
        incident_status_counts={str(k): int(v) for k, v in status_counts.items()},
        blocked_ips_active=int(blocked_active),
        responses_succeeded=int(resp_succeeded),
        responses_failed=int(resp_failed),
        responses_simulated=int(resp_simulated),
        pending_approvals=int(pending_approvals),
        response_activity=[activity[key] for key in sorted(activity)],
        source_timeseries=[source_buckets[key] for key in sorted(source_buckets)],
        top_source_ips=top_source_ips,
    )


@dataclass(frozen=True)
class AuditFilters:
    search: str | None = None
    action: str | None = None
    resource_type: str | None = None
    user_id: uuid.UUID | None = None
    start_time: datetime | None = None
    end_time: datetime | None = None
    page: int = 1
    page_size: int = 20


def list_audit_logs(session: Session, filters: AuditFilters) -> AuditLogListResponse:
    for label, value in (("start_time", filters.start_time), ("end_time", filters.end_time)):
        if value is not None and value.tzinfo is None:
            raise BusinessRuleError(f"The '{label}' filter must include a timezone.")
    if (
        filters.start_time is not None
        and filters.end_time is not None
        and filters.start_time >= filters.end_time
    ):
        raise BusinessRuleError("The 'start_time' filter must precede 'end_time'.")

    conditions: list[ColumnExpressionArgument[bool]] = []
    if filters.search:
        term = f"%{filters.search.strip()}%"
        conditions.append(AuditLog.action.ilike(term) | AuditLog.resource_id.ilike(term))
    if filters.action:
        conditions.append(AuditLog.action == filters.action.strip())
    if filters.resource_type:
        conditions.append(AuditLog.resource_type == filters.resource_type.strip())
    if filters.user_id is not None:
        conditions.append(AuditLog.user_id == filters.user_id)
    if filters.start_time is not None:
        conditions.append(AuditLog.created_at >= filters.start_time)
    if filters.end_time is not None:
        conditions.append(AuditLog.created_at <= filters.end_time)

    total = session.scalar(select(func.count()).select_from(AuditLog).where(*conditions)) or 0
    rows = session.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.created_at.desc())
        .offset((filters.page - 1) * filters.page_size)
        .limit(filters.page_size)
    ).all()

    user_ids = {row.user_id for row in rows if row.user_id is not None}
    usernames: dict[uuid.UUID, str] = {}
    if user_ids:
        usernames = {
            user.id: user.username
            for user in session.scalars(select(User).where(User.id.in_(user_ids))).all()
        }

    return AuditLogListResponse(
        items=[
            AuditLogRead(
                id=row.id,
                user_id=row.user_id,
                username=usernames.get(row.user_id) if row.user_id else None,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                ip_address=str(row.ip_address) if row.ip_address is not None else None,
                details=row.details if isinstance(row.details, dict) else None,
                created_at=row.created_at,
            )
            for row in rows
        ],
        total=int(total),
        page=filters.page,
        page_size=filters.page_size,
        pages=math.ceil(int(total) / filters.page_size) if total else 0,
    )
