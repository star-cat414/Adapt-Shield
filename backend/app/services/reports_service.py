"""Phase 12 SOC reports & security analytics.

All aggregates are SQL-computed over stored PostgreSQL data for an explicit
UTC period (24h/7d/30d/90d presets or a validated custom range ≤ 90 days).
Exports are generated on demand (no stored files): CSV rows are escaped
against formula injection and capped; PDFs are rendered server-side with
ReportLab. Every generation is audit-logged, which also backs report
history — no new storage complexity.
"""

from __future__ import annotations

import csv
import io
import json
import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnExpressionArgument, String, func, literal, or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import BusinessRuleError, PermissionDeniedError
from app.core.permissions import Permission, permissions_for_roles
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.threat_indicator import ThreatIndicator
from app.models.user import User
from app.schemas.reports import (
    ReportExportRequest,
    ReportHistoryListResponse,
    ReportHistoryRead,
    ReportsOverviewRead,
)
from app.services.audit_service import record_audit
from app.services.dashboard_service import _classify_category

EXPORT_ROW_LIMIT = 1000
MAX_RANGE_DAYS = 90
ALLOWED_RANGE_HOURS = (24, 168, 720, 2160, 8760)
_PENDING_STATUSES = ("pending", "pending_approval", "approved", "executing", "unblock_pending")
SEVERITY_LEVEL_RANGES: dict[str, tuple[int, int]] = {
    "critical": (12, 15),
    "high": (8, 11),
    "medium": (4, 7),
    "low": (1, 3),
    "informational": (0, 0),
}


def resolve_period(
    *,
    start_time: datetime | None,
    end_time: datetime | None,
    range_hours: int | None,
) -> tuple[datetime, datetime, int]:
    now = datetime.now(UTC)
    if start_time is not None or end_time is not None:
        if start_time is None or end_time is None:
            raise BusinessRuleError("Provide both start_time and end_time, or neither.")
        if start_time.tzinfo is None or end_time.tzinfo is None:
            raise BusinessRuleError("Report time filters must include a timezone.")
        if start_time >= end_time:
            raise BusinessRuleError("The reporting period start must precede its end.")
        if end_time - start_time > timedelta(days=MAX_RANGE_DAYS):
            raise BusinessRuleError(f"Reporting periods are limited to {MAX_RANGE_DAYS} days.")
        hours = int((end_time - start_time).total_seconds() // 3600)
        return start_time.astimezone(UTC), end_time.astimezone(UTC), max(hours, 1)
    hours = range_hours if range_hours is not None else 24
    if hours not in ALLOWED_RANGE_HOURS:
        raise BusinessRuleError("range_hours must be one of 24, 168, 720, 2160, or 8760.")
    return now - timedelta(hours=hours), now, hours


def _severity_bucket(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    if level >= 1:
        return "low"
    return "informational"


def _category_condition(category: str) -> ColumnExpressionArgument[bool]:
    value = category.strip().lower()
    return or_(
        Alert.source_type == value,
        func.lower(Alert.alert_category).contains(value),
        Alert.rule_groups.cast(String).ilike(f"%{value}%"),
        func.lower(Alert.rule_description).contains(value),
    )


def _alert_conditions(
    *,
    start: datetime,
    end: datetime,
    severity: str | None,
    category: str | None,
    apply_severity: bool = True,
) -> list[ColumnExpressionArgument[bool]]:
    conditions: list[ColumnExpressionArgument[bool]] = [
        Alert.alert_timestamp >= start,
        Alert.alert_timestamp <= end,
    ]
    if apply_severity and severity:
        low, high = SEVERITY_LEVEL_RANGES[severity]
        conditions.append(Alert.rule_level.between(low, high))
    if category:
        conditions.append(_category_condition(category))
    return conditions


def _floor(value: datetime, *, hourly: bool) -> datetime:
    if hourly:
        return value.replace(minute=0, second=0, microsecond=0)
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


def _bucket_starts(start: datetime, end: datetime, *, hourly: bool) -> list[datetime]:
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    cursor = _floor(start, hourly=hourly)
    buckets: list[datetime] = []
    while cursor <= end:
        buckets.append(cursor)
        cursor += step
    return buckets


def get_overview(
    session: Session,
    *,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    range_hours: int | None = None,
    severity: str | None = None,
    category: str | None = None,
) -> ReportsOverviewRead:
    start, end, hours = resolve_period(
        start_time=start_time, end_time=end_time, range_hours=range_hours
    )
    hourly = (end - start) <= timedelta(hours=48)
    trunc = "hour" if hourly else "day"
    previous_start = start - (end - start)

    base_no_severity = _alert_conditions(
        start=start, end=end, severity=None, category=category, apply_severity=False
    )
    filtered = _alert_conditions(start=start, end=end, severity=severity, category=category)

    alerts_total = session.scalar(
        select(func.count()).select_from(Alert).where(*filtered)
    ) or 0
    previous_total = session.scalar(
        select(func.count()).select_from(Alert).where(
            Alert.alert_timestamp >= previous_start,
            Alert.alert_timestamp < start,
            *([_category_condition(category)] if category else []),
            *(
                [Alert.rule_level.between(*SEVERITY_LEVEL_RANGES[severity])]
                if severity
                else []
            ),
        )
    ) or 0
    trend_pct = (
        round((int(alerts_total) - int(previous_total)) / int(previous_total) * 100, 1)
        if previous_total
        else None
    )

    # Severity distribution: category filter applies, severity filter does not.
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for level, count in session.execute(
        select(Alert.rule_level, func.count()).where(*base_no_severity).group_by(Alert.rule_level)
    ).all():
        severity_counts[_severity_bucket(int(level))] += int(count)

    # Alert time series (severity + category filters applied).
    from app.schemas.dashboard import DashboardTimeBucket

    alert_bucket_expr = func.date_trunc(literal(trunc), Alert.alert_timestamp)
    grouped = session.execute(
        select(alert_bucket_expr, Alert.rule_level, func.count())
        .where(*filtered)
        .group_by(alert_bucket_expr, Alert.rule_level)
    ).all()
    series = {
        bucket: DashboardTimeBucket(bucket=bucket, total=0, critical=0, high=0, medium=0, low=0)
        for bucket in _bucket_starts(start, end, hourly=hourly)
    }
    # DashboardTimeBucket has no informational field; level-0 alerts count
    # into total (and into low on the shared dashboard chart) — here they are
    # added to total only, keeping series totals exact.
    for bucket_value, level, count in grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, hourly=hourly)
        entry = series.setdefault(
            key, DashboardTimeBucket(bucket=key, total=0, critical=0, high=0, medium=0, low=0)
        )
        bucket_name = _severity_bucket(int(level))
        if bucket_name != "informational":
            setattr(entry, bucket_name, getattr(entry, bucket_name) + int(count))
        entry.total += int(count)
    timeseries = [series[key] for key in sorted(series)]

    # Attack categories (severity filter applies, category filter does not).
    category_conds = _alert_conditions(
        start=start, end=end, severity=severity, category=None
    )
    category_rows = session.execute(
        select(Alert.source_type, Alert.alert_category, Alert.decoder_name, func.count())
        .where(*category_conds)
        .group_by(Alert.source_type, Alert.alert_category, Alert.decoder_name)
    ).all()
    cat_counts: dict[str, int] = {}
    for source_type, cat, decoder, count in category_rows:
        label = _classify_category(source_type, cat, decoder)
        cat_counts[label] = cat_counts.get(label, 0) + int(count)
    from app.schemas.dashboard import DashboardCategoryCount

    categories = [
        DashboardCategoryCount(category=label, count=count)
        for label, count in sorted(cat_counts.items(), key=lambda item: item[1], reverse=True)[:8]
    ]

    # Incidents (created in period; severity filter applies to incident severity).
    incident_conds: list[ColumnExpressionArgument[bool]] = [
        Incident.created_at >= start,
        Incident.created_at <= end,
    ]
    if severity:
        incident_conds.append(Incident.severity == severity)
    incidents_total = session.scalar(
        select(func.count()).select_from(Incident).where(*incident_conds)
    ) or 0
    status_counts = dict(
        session.execute(
            select(Incident.status, func.count())
            .where(*incident_conds)
            .group_by(Incident.status)
        ).all()
    )
    incidents_active = sum(
        int(status_counts.get(s, 0)) for s in ("new", "open", "investigating", "contained")
    )

    incident_bucket_expr = func.date_trunc(literal(trunc), Incident.created_at)
    incident_grouped = session.execute(
        select(incident_bucket_expr, Incident.status, func.count())
        .where(*incident_conds)
        .group_by(incident_bucket_expr, Incident.status)
    ).all()
    incident_series: dict[datetime, dict[str, Any]] = {
        bucket: {
            "bucket": bucket.isoformat(), "new": 0, "open": 0, "investigating": 0,
            "contained": 0, "resolved": 0, "closed": 0, "false_positive": 0, "total": 0,
        }
        for bucket in _bucket_starts(start, end, hourly=hourly)
    }
    for bucket_value, status, count in incident_grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, hourly=hourly)
        entry = incident_series.setdefault(
            key,
            {
                "bucket": key.isoformat(), "new": 0, "open": 0, "investigating": 0,
                "contained": 0, "resolved": 0, "closed": 0, "false_positive": 0, "total": 0,
            },
        )
        if str(status) in entry:
            entry[str(status)] += int(count)
        entry["total"] += int(count)
    incident_trends = [incident_series[key] for key in sorted(incident_series)]

    # Responses (alert severity/category filters apply via the linked alert).
    response_conds: list[ColumnExpressionArgument[bool]] = [
        ResponseAction.action_type.in_(["block_ip", "unblock_ip"]),
        ResponseAction.created_at >= start,
        ResponseAction.created_at <= end,
    ]
    if severity or category:
        low, high = SEVERITY_LEVEL_RANGES[severity] if severity else (0, 15)
        if severity:
            response_conds.append(Alert.rule_level.between(low, high))
        if category:
            response_conds.append(_category_condition(category))
    resp_stmt = (
        select(ResponseAction.execution_status, func.count())
        .select_from(ResponseAction)
        .outerjoin(Alert, Alert.id == ResponseAction.alert_id)
        .where(*response_conds)
        .group_by(ResponseAction.execution_status)
    )
    resp_counts = dict(session.execute(resp_stmt).all())
    responses_total = sum(int(v) for v in resp_counts.values())
    responses_simulated = int(resp_counts.get("skipped", 0))
    responses_pending = sum(int(resp_counts.get(s, 0)) for s in _PENDING_STATUSES)
    pending_approvals = session.scalar(
        select(func.count()).select_from(ResponseAction).where(
            ResponseAction.action_type == "policy_evaluation",
            ResponseAction.execution_status == "pending_approval",
        )
    ) or 0

    response_bucket_expr = func.date_trunc(literal(trunc), ResponseAction.created_at)
    response_grouped = session.execute(
        select(response_bucket_expr, ResponseAction.execution_status, func.count())
        .select_from(ResponseAction)
        .outerjoin(Alert, Alert.id == ResponseAction.alert_id)
        .where(*response_conds)
        .group_by(response_bucket_expr, ResponseAction.execution_status)
    ).all()
    from app.schemas.dashboard import DashboardResponseBucket

    activity: dict[datetime, DashboardResponseBucket] = {
        bucket: DashboardResponseBucket(bucket=bucket, succeeded=0, failed=0, simulated=0, pending=0)
        for bucket in _bucket_starts(start, end, hourly=hourly)
    }
    for bucket_value, status, count in response_grouped:
        if not isinstance(bucket_value, datetime):
            continue
        key = _floor(bucket_value, hourly=hourly)
        entry = activity.setdefault(
            key, DashboardResponseBucket(bucket=key, succeeded=0, failed=0, simulated=0, pending=0)
        )
        amount = int(count)
        if status == "succeeded":
            entry.succeeded += amount
        elif status == "failed":
            entry.failed += amount
        elif status == "skipped":
            entry.simulated += amount
        elif status in _PENDING_STATUSES:
            entry.pending += amount

    # Firewall activity (project-managed records only).
    blocked_active = session.scalar(
        select(func.count()).select_from(BlockedIP).where(BlockedIP.status == "active")
    ) or 0
    blocks_created = session.scalar(
        select(func.count()).select_from(BlockedIP).where(
            BlockedIP.blocked_at >= start, BlockedIP.blocked_at <= end
        )
    ) or 0
    unblocks = session.scalar(
        select(func.count()).select_from(BlockedIP).where(
            BlockedIP.unblocked_at >= start, BlockedIP.unblocked_at <= end
        )
    ) or 0
    expired = session.scalar(
        select(func.count()).select_from(BlockedIP).where(
            BlockedIP.expires_at >= start,
            BlockedIP.expires_at <= end,
            BlockedIP.status == "unblocked",
        )
    ) or 0
    firewall_failed = session.scalar(
        select(func.count()).select_from(ResponseAction).where(
            ResponseAction.action_type.in_(["block_ip", "unblock_ip"]),
            ResponseAction.execution_status == "failed",
            ResponseAction.created_at >= start,
            ResponseAction.created_at <= end,
        )
    ) or 0

    return ReportsOverviewRead(
        generated_at=datetime.now(UTC),
        period_start=start,
        period_end=end,
        range_hours=hours,
        severity_filter=severity,
        category_filter=category,
        alerts_total=int(alerts_total),
        alerts_previous_total=int(previous_total),
        alerts_trend_pct=trend_pct,
        severity_counts=severity_counts,
        timeseries=timeseries,
        categories=categories,
        incidents_total=int(incidents_total),
        incidents_active=int(incidents_active),
        incidents_resolved=int(status_counts.get("resolved", 0)),
        incidents_false_positive=int(status_counts.get("false_positive", 0)),
        incident_status_counts={str(k): int(v) for k, v in status_counts.items()},
        incident_trends=incident_trends,
        responses_total=int(responses_total),
        responses_succeeded=int(resp_counts.get("succeeded", 0)),
        responses_failed=int(resp_counts.get("failed", 0)),
        responses_simulated=responses_simulated,
        responses_pending=int(responses_pending),
        pending_approvals=int(pending_approvals),
        response_activity=[activity[key] for key in sorted(activity)],
        firewall_blocks_created=int(blocks_created),
        firewall_unblocks=int(unblocks),
        firewall_expired=int(expired),
        firewall_failed=int(firewall_failed),
        blocked_ips_active=int(blocked_active),
    )


# --------------------------------------------------------------------------- #
# CSV export
# --------------------------------------------------------------------------- #


def _safe_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    stripped = text.lstrip()
    if stripped[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def _rows_for_type(
    session: Session,
    *,
    report_type: str,
    start: datetime,
    end: datetime,
    severity: str | None,
    category: str | None,
) -> tuple[list[str], list[list[Any]], bool]:
    """Return (headers, rows, truncated) capped at EXPORT_ROW_LIMIT rows."""

    limit = EXPORT_ROW_LIMIT + 1

    def finish(headers: list[str], rows: list[list[Any]]) -> tuple[list[str], list[list[Any]], bool]:
        return headers, rows[:EXPORT_ROW_LIMIT], len(rows) > EXPORT_ROW_LIMIT

    if report_type == "alerts":
        conds = _alert_conditions(start=start, end=end, severity=severity, category=category)
        rows_db = session.scalars(
            select(Alert).where(*conds).order_by(Alert.alert_timestamp.desc()).limit(limit)
        ).all()
        return finish(
            ["id", "wazuh_alert_id", "timestamp_utc", "severity", "rule_id", "rule_level",
             "description", "source_ip", "source_port", "destination_ip", "destination_port",
             "protocol", "agent_name", "source_type", "alert_category", "decoder_name", "status"],
            [
                [a.id, a.wazuh_alert_id, a.alert_timestamp.isoformat(), _severity_bucket(a.rule_level),
                 a.rule_id, a.rule_level, a.rule_description, a.source_ip, a.source_port,
                 a.destination_ip, a.destination_port, a.protocol, a.agent_name, a.source_type,
                 a.alert_category, a.decoder_name, a.status]
                for a in rows_db
            ],
        )

    if report_type == "incidents":
        conds2: list[ColumnExpressionArgument[bool]] = [
            Incident.created_at >= start, Incident.created_at <= end
        ]
        if severity:
            conds2.append(Incident.severity == severity)
        rows_db = session.scalars(
            select(Incident).where(*conds2).order_by(Incident.created_at.desc()).limit(limit)
        ).all()
        ids = [row.id for row in rows_db]
        counts: dict[Any, int] = {}
        if ids:
            from app.models.associations import incident_alerts

            counts = dict(
                session.execute(
                    select(incident_alerts.c.incident_id, func.count())
                    .where(incident_alerts.c.incident_id.in_(ids))
                    .group_by(incident_alerts.c.incident_id)
                ).all()
            )
        return finish(
            ["id", "incident_number", "title", "severity", "status", "incident_type",
             "source_ip", "destination_ip", "protocol", "detection_source", "assigned_user_id",
             "first_seen", "last_seen", "resolved_at", "closed_at", "created_at", "alert_count"],
            [
                [i.id, i.incident_number, i.title, i.severity, i.status, i.incident_type,
                 i.source_ip, i.destination_ip, i.protocol, i.detection_source, i.assigned_user_id,
                 i.first_seen.isoformat(), i.last_seen.isoformat(),
                 i.resolved_at.isoformat() if i.resolved_at else "",
                 i.closed_at.isoformat() if i.closed_at else "",
                 i.created_at.isoformat(), counts.get(i.id, 0)]
                for i in rows_db
            ],
        )

    if report_type == "responses":
        conds3: list[ColumnExpressionArgument[bool]] = [
            ResponseAction.created_at >= start, ResponseAction.created_at <= end
        ]
        stmt = select(ResponseAction)
        if severity or category:
            stmt = stmt.outerjoin(Alert, Alert.id == ResponseAction.alert_id)
            if severity:
                low, high = SEVERITY_LEVEL_RANGES[severity]
                conds3.append(Alert.rule_level.between(low, high))
            if category:
                conds3.append(_category_condition(category))
        rows_db = session.scalars(
            stmt.where(*conds3).order_by(ResponseAction.created_at.desc()).limit(limit)
        ).all()
        return finish(
            ["id", "created_at", "action_type", "decision_type", "execution_status",
             "execution_mode", "target_ip", "incident_id", "policy_id", "alert_id",
             "requested_by", "approved_by", "approved_at", "executed_at", "completed_at",
             "expires_at", "result", "error_message"],
            [
                [r.id, r.created_at.isoformat(), r.action_type, r.decision_type, r.execution_status,
                 r.execution_mode, r.target_ip, r.incident_id, r.policy_id, r.alert_id,
                 r.requested_by, r.approved_by_id,
                 r.approved_at.isoformat() if r.approved_at else "",
                 r.executed_at.isoformat() if r.executed_at else "",
                 r.completed_at.isoformat() if r.completed_at else "",
                 r.expires_at.isoformat() if r.expires_at else "",
                 r.result, r.error_message]
                for r in rows_db
            ],
        )

    if report_type == "firewall":
        rows_db = session.scalars(
            select(BlockedIP)
            .where(BlockedIP.blocked_at >= start, BlockedIP.blocked_at <= end)
            .order_by(BlockedIP.blocked_at.desc())
            .limit(limit)
        ).all()
        return finish(
            ["id", "ip_address", "reason", "source", "status", "incident_id",
             "blocked_at", "expires_at", "unblocked_at"],
            [
                [b.id, b.ip_address, b.reason, b.source, b.status, b.incident_id,
                 b.blocked_at.isoformat(),
                 b.expires_at.isoformat() if b.expires_at else "",
                 b.unblocked_at.isoformat() if b.unblocked_at else ""]
                for b in rows_db
            ],
        )

    if report_type == "threat-intel":
        rows_db = session.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.last_seen >= start, ThreatIndicator.first_seen <= end)
            .order_by(ThreatIndicator.last_seen.desc())
            .limit(limit)
        ).all()
        return finish(
            ["id", "kind", "value", "category", "confidence", "source", "comment",
             "first_seen", "last_seen", "created_by_id"],
            [
                [t.id, t.kind, t.value, t.category, t.confidence, t.source, t.comment,
                 t.first_seen.isoformat(), t.last_seen.isoformat(), t.created_by_id]
                for t in rows_db
            ],
        )

    if report_type == "audit":
        rows_db = session.scalars(
            select(AuditLog)
            .where(AuditLog.created_at >= start, AuditLog.created_at <= end)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        ).all()
        user_ids = {row.user_id for row in rows_db if row.user_id is not None}
        usernames: dict[Any, str] = {}
        if user_ids:
            usernames = {
                u.id: u.username
                for u in session.scalars(select(User).where(User.id.in_(user_ids))).all()
            }
        return finish(
            ["id", "created_at", "user_id", "username", "action", "resource_type",
             "resource_id", "ip_address", "details"],
            [
                [a.id, a.created_at.isoformat(), a.user_id, usernames.get(a.user_id or uuid.UUID(int=0), ""),
                 a.action, a.resource_type, a.resource_id, a.ip_address,
                 json.dumps(a.details, sort_keys=True) if isinstance(a.details, dict) else ""]
                for a in rows_db
            ],
        )

    # overview (summary CSV)
    overview = get_overview(
        session, start_time=start, end_time=end, severity=severity, category=category
    )
    rows_out: list[list[Any]] = [
        ["summary", "alerts_total", overview.alerts_total],
        ["summary", "alerts_previous_total", overview.alerts_previous_total],
        ["summary", "incidents_total", overview.incidents_total],
        ["summary", "incidents_active", overview.incidents_active],
        ["summary", "responses_succeeded", overview.responses_succeeded],
        ["summary", "responses_failed", overview.responses_failed],
        ["summary", "responses_simulated", overview.responses_simulated],
        ["summary", "pending_approvals", overview.pending_approvals],
        ["summary", "blocked_ips_active", overview.blocked_ips_active],
        ["summary", "firewall_blocks_created", overview.firewall_blocks_created],
        ["summary", "firewall_unblocks", overview.firewall_unblocks],
        ["summary", "firewall_expired", overview.firewall_expired],
    ]
    for level, count in overview.severity_counts.items():
        rows_out.append(["severity", level, count])
    for entry in overview.categories:
        rows_out.append(["category", entry.category, entry.count])
    for bucket in overview.timeseries:
        rows_out.append(["timeseries", bucket.bucket.isoformat(), bucket.total,
                         bucket.critical, bucket.high, bucket.medium, bucket.low])
    padded = [row + [""] * (7 - len(row)) for row in rows_out]
    return finish(["section", "metric", "value_or_detail", "critical", "high", "medium", "low"], padded)


def generate_csv(
    session: Session,
    *,
    report_type: str,
    start: datetime,
    end: datetime,
    severity: str | None,
    category: str | None,
) -> tuple[bytes, int, bool]:
    headers, rows, truncated = _rows_for_type(
        session, report_type=report_type, start=start, end=end, severity=severity, category=category
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([_safe_cell(value) for value in row])
    return buffer.getvalue().encode("utf-8"), len(rows), truncated


def record_report_audit(
    session: Session,
    *,
    actor: User,
    report_type: str,
    export_format: str,
    start: datetime,
    end: datetime,
    severity: str | None,
    category: str | None,
    row_count: int,
    ip_address: str | None,
) -> None:
    record_audit(
        session,
        action="report.generated",
        resource_type="report",
        resource_id=f"{report_type}.{export_format}",
        user_id=actor.id,
        ip_address=ip_address,
        details={
            "report_type": report_type,
            "format": export_format,
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
            "severity": severity,
            "category": category,
            "row_count": row_count,
        },
    )
    session.flush()


def list_history(
    session: Session,
    *,
    report_type: str | None = None,
    export_format: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> ReportHistoryListResponse:
    conditions = [AuditLog.action == "report.generated", AuditLog.resource_type == "report"]
    if report_type:
        conditions.append(AuditLog.resource_id.like(f"{report_type}.%"))
    total = session.scalar(
        select(func.count()).select_from(AuditLog).where(*conditions)
    ) or 0
    rows = session.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    user_ids = {row.user_id for row in rows if row.user_id is not None}
    usernames: dict[Any, str] = {}
    if user_ids:
        usernames = {
            u.id: u.username
            for u in session.scalars(select(User).where(User.id.in_(user_ids))).all()
        }

    def _parse_dt(value: Any) -> datetime | None:
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    items: list[ReportHistoryRead] = []
    for row in rows:
        details = row.details if isinstance(row.details, dict) else {}
        fmt = str(details.get("format") or (row.resource_id or "").split(".")[-1] or "unknown")
        rtype = str(details.get("report_type") or (row.resource_id or "").split(".")[0] or "unknown")
        if export_format and fmt != export_format:
            continue
        items.append(
            ReportHistoryRead(
                id=row.id,
                report_name=f"{rtype} ({fmt.upper()})",
                report_type=rtype,
                export_format=fmt,
                generated_by_id=row.user_id,
                generated_by_username=usernames.get(row.user_id) if row.user_id else None,
                generated_at=row.created_at,
                period_start=_parse_dt(details.get("period_start")),
                period_end=_parse_dt(details.get("period_end")),
                status="generated",
            )
        )
    return ReportHistoryListResponse(
        items=items,
        total=int(total),
        page=page,
        page_size=page_size,
        pages=math.ceil(int(total) / page_size) if total else 0,
    )


def ensure_audit_export_allowed(actor: User) -> None:
    granted = permissions_for_roles(role.name for role in actor.roles)
    if Permission.AUDIT_READ not in granted:
        raise PermissionDeniedError()


# --------------------------------------------------------------------------- #
# PDF generation (ReportLab, server-side)
# --------------------------------------------------------------------------- #


def _pdf_table(headers: list[str], rows: list[list[Any]], widths: list[float] | None = None):
    from reportlab.lib import colors
    from reportlab.platypus import Table, TableStyle

    def fmt(value: Any) -> str:
        text = "" if value is None else str(value)
        return text if len(text) <= 90 else text[:87] + "..."

    data = [[fmt(h) for h in headers]] + [[fmt(v) for v in row] for row in rows]
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151F35")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#263354")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF2F9")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def generate_pdf(
    session: Session,
    *,
    report_type: str,
    start: datetime,
    end: datetime,
    severity: str | None,
    category: str | None,
) -> tuple[bytes, int]:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        ListFlowable,
        ListItem,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    overview = get_overview(
        session, start_time=start, end_time=end, severity=severity, category=category
    )
    headers, rows, truncated = _rows_for_type(
        session, report_type=report_type, start=start, end=end,
        severity=severity, category=category,
    )

    buffer = io.BytesIO()

    def _footer(canvas, doc):  # noqa: ANN001 - reportlab callback signature
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#6B7BA3"))
        canvas.drawString(15 * mm, 12 * mm, "AIR/SOC - Automated Incident Response System")
        canvas.drawRightString(A4[0] - 15 * mm, 12 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"AIR/SOC {report_type} report",
        compress=0,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Title"], fontSize=20, leading=24,
        textColor=colors.HexColor("#151F35"), alignment=0,
    )
    heading = ParagraphStyle(
        "ReportHeading", parent=styles["Heading2"], fontSize=13, leading=16,
        textColor=colors.HexColor("#1D4ED8"), spaceBefore=14, spaceAfter=6,
    )
    body = ParagraphStyle(
        "ReportBody", parent=styles["BodyText"], fontSize=10, leading=14,
        textColor=colors.HexColor("#263354"),
    )
    meta = ParagraphStyle(
        "ReportMeta", parent=body, fontSize=9, textColor=colors.HexColor("#6B7BA3"),
    )

    generated = datetime.now(UTC)
    elements: list[Any] = [
        Paragraph("AIR/SOC - Security Operations Report", title_style),
        Spacer(1, 4 * mm),
        Paragraph(
            f"Report: {report_type.replace('-', ' ').title()} &nbsp;|&nbsp; "
            f"Generated: {generated.isoformat()} UTC &nbsp;|&nbsp; "
            f"Period: {start.isoformat()} to {end.isoformat()} (UTC)",
            meta,
        ),
    ]
    if severity or category:
        elements.append(
            Paragraph(
                f"Filters: severity={severity or 'any'}, category={category or 'any'}",
                meta,
            )
        )
    elements.append(Spacer(1, 4 * mm))

    denom = overview.responses_succeeded + overview.responses_failed
    success_rate = (
        f"{round(overview.responses_succeeded / denom * 100, 1)}%"
        if denom
        else "n/a (no executed responses in period)"
    )
    top_category = overview.categories[0].category if overview.categories else "none observed"
    elements.append(Paragraph("Executive summary", heading))
    elements.append(
        Paragraph(
            f"During the selected period the platform stored {overview.alerts_total} alert(s) "
            f"(previous period: {overview.alerts_previous_total}), including "
            f"{overview.severity_counts.get('critical', 0)} critical and "
            f"{overview.severity_counts.get('informational', 0)} informational. "
            f"{overview.incidents_total} incident(s) were created ({overview.incidents_active} active, "
            f"{overview.incidents_resolved} resolved, {overview.incidents_false_positive} false positive). "
            f"Automated responses: {overview.responses_total} total, {overview.responses_succeeded} succeeded, "
            f"{overview.responses_failed} failed, {overview.responses_simulated} simulated, "
            f"{overview.responses_pending} pending (success rate of executed: {success_rate}). "
            f"Project-managed firewall blocks: {overview.blocked_ips_active} active, "
            f"{overview.firewall_blocks_created} created in period, {overview.firewall_expired} expired. "
            f"Dominant attack category: {top_category}.",
            body,
        )
    )

    elements.append(Paragraph("KPI summary", heading))
    kpi_data = [
        ["Metric", "Value"],
        ["Alerts in period", overview.alerts_total],
        ["Critical alerts", overview.severity_counts.get("critical", 0)],
        ["High alerts", overview.severity_counts.get("high", 0)],
        ["Medium alerts", overview.severity_counts.get("medium", 0)],
        ["Low alerts", overview.severity_counts.get("low", 0)],
        ["Informational alerts", overview.severity_counts.get("informational", 0)],
        ["Incidents created", overview.incidents_total],
        ["Incidents active", overview.incidents_active],
        ["Incidents resolved", overview.incidents_resolved],
        ["Incidents false positive", overview.incidents_false_positive],
        ["Responses succeeded", overview.responses_succeeded],
        ["Responses failed", overview.responses_failed],
        ["Responses simulated", overview.responses_simulated],
        ["Pending approvals", overview.pending_approvals],
        ["Blocked IPs (active)", overview.blocked_ips_active],
        ["Blocks created in period", overview.firewall_blocks_created],
        ["Unblocks in period", overview.firewall_unblocks],
        ["Expired blocks in period", overview.firewall_expired],
    ]
    kpi_table = Table(kpi_data, colWidths=[95 * mm, 75 * mm])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151F35")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#263354")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF2F9")]),
            ]
        )
    )
    elements.append(kpi_table)

    findings: list[str] = []
    if overview.severity_counts.get("critical", 0) > 0:
        findings.append(
            f"{overview.severity_counts.get('critical', 0)} critical alert(s) were recorded in the period and should be reviewed first."
        )
    findings.append(f"Dominant observed attack category: {top_category}.")
    if overview.pending_approvals:
        findings.append(f"{overview.pending_approvals} response decision(s) await approval.")
    if overview.responses_failed:
        findings.append(
            f"{overview.responses_failed} response execution(s) failed; review the response history for error categories."
        )
    if overview.responses_simulated:
        findings.append(
            f"{overview.responses_simulated} simulated (dry-run) response(s) made no firewall change."
        )
    if overview.firewall_expired:
        findings.append(f"{overview.firewall_expired} temporary block(s) expired in the period.")
    if not findings:
        findings.append("No notable findings recorded for this period.")
    elements.append(Paragraph("Important findings", heading))
    elements.append(
        ListFlowable([ListItem(Paragraph(text, body)) for text in findings], bulletType="bullet")
    )

    elements.append(Paragraph("Detailed records", heading))
    if rows:
        elements.append(_pdf_table(headers, rows[:50]))
        if len(rows) > 50:
            elements.append(
                Paragraph(
                    f"Showing first 50 of {len(rows)} exported rows. Use CSV export for the full capped dataset (max {EXPORT_ROW_LIMIT} rows).",
                    meta,
                )
            )
    else:
        elements.append(Paragraph("No records matched the selected filters for this report type.", body))

    elements.append(Paragraph("Data limitations", heading))
    elements.append(
        Paragraph(
            "Figures are computed only from locally stored PostgreSQL telemetry for the "
            "selected UTC period. Simulated (dry-run) responses are counted separately and "
            "never as successes. Attack categories are classified from stored alert fields; "
            "unknown events are reported as Other. Host CPU/memory/disk metrics are not "
            "available through the restricted firewall helper and are excluded.",
            body,
        )
    )
    if truncated:
        elements.append(
            Paragraph(
                f"Export row limit reached ({EXPORT_ROW_LIMIT} rows). Narrow the date range or filters for a complete dataset.",
                body,
            )
        )

    doc.build(elements, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue(), len(rows)

