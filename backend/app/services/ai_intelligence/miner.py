"""Attack pattern discovery over locally stored alerts.

Deterministic clustering (no external service required): each pattern type
groups stored alerts by behavior signature and, above a minimum volume,
produces a PatternDraft with sanitized evidence for rule generation.
Behavior-level keys (not per-IP) keep recommendations deduplicated.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.alert import Alert

SSH_FAIL_RULES = ("5760", "5763", "5758", "5503", "2502", "2501")
XSS_TOKENS = ("<script", "onerror", "javascript:", "<svg", "<iframe", "alert(")
SQLI_TOKENS = ("union select", "sleep(", "information_schema", "or 1=1", "drop table", "benchmark(")
TRAVERSAL_TOKENS = ("../", "etc/passwd", "..%2f", "%2e%2e", "boot.ini", "..;/")
SCANNER_TOKENS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab")


@dataclass
class PatternDraft:
    pattern_key: str
    name: str
    category: str
    detection_source: str
    target_engine: str
    risk_level: str
    event_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    coverage: str = "insufficient_evidence"
    anomaly_score: float | None = None
    fingerprint: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


def _risk(count: int, max_level: int | None) -> str:
    if count >= 50 or (max_level or 0) >= 10:
        return "high"
    if count >= 15 or (max_level or 0) >= 7:
        return "medium"
    return "low"


def _fingerprint(key: str, tokens: dict[str, int], rule_ids: list[str]) -> str:
    material = "|".join([key, *sorted(tokens), *sorted(set(rule_ids))])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:64]


def _anomaly_score(count: int, max_level: int | None, *, min_events: int) -> float:
    volume = 1.0 - math.exp(-max(count, 0) / max(min_events * 4, 1))
    severity = min(max(max_level or 0, 0), 15) / 15.0
    return round(min(1.0, max(0.0, 0.65 * volume + 0.35 * severity)), 3)


def _coverage_for(key: str, count: int, rule_ids: list[str], min_events: int) -> str:
    """Honest novelty language: existing-rule evidence is not proof of a new attack."""
    if count < min_events:
        return "insufficient_evidence"
    if key in {
        "ssh-auth-failure-burst",
        "web-scanner-ua",
        "network-port-scan-burst",
    }:
        # Built-in Wazuh/Suricata rules already fire for these behaviors; the
        # adaptive value is correlation/threshold tuning at another layer.
        return "known_intensity"
    if rule_ids:
        return "potentially_unrecognized"
    return "insufficient_evidence"


def _finalize_draft(draft: PatternDraft, *, min_events: int) -> PatternDraft:
    rule_ids = [str(v) for v in (draft.evidence.get("rule_ids") or [])]
    tokens = draft.evidence.get("tokens") or {}
    draft.coverage = _coverage_for(draft.pattern_key, draft.event_count, rule_ids, min_events)
    max_level = draft.evidence.get("max_rule_level")
    draft.anomaly_score = _anomaly_score(
        draft.event_count,
        int(max_level) if isinstance(max_level, int) else None,
        min_events=min_events,
    )
    draft.fingerprint = _fingerprint(draft.pattern_key, tokens, rule_ids)
    draft.evidence["coverage"] = draft.coverage
    draft.evidence["anomaly_score"] = draft.anomaly_score
    draft.evidence["fingerprint"] = draft.fingerprint
    draft.evidence["existing_rule_ids"] = sorted(set(rule_ids))
    return draft


def _token_counts(samples: list[str], tokens: tuple[str, ...]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for sample in samples:
        lowered = sample.lower()
        for token in tokens:
            if token in lowered:
                counts[token] = counts.get(token, 0) + 1
    return counts


def _base_query(session: Session, since: datetime):
    return session.query(Alert).where(Alert.alert_timestamp >= since)


def _stats(session: Session, condition) -> tuple[int, datetime | None, datetime | None, int | None]:
    count, first_seen, last_seen, max_level = session.execute(
        select(
            func.count(Alert.id),
            func.min(Alert.alert_timestamp),
            func.max(Alert.alert_timestamp),
            func.max(Alert.rule_level),
        ).where(condition)
    ).one()
    return int(count or 0), first_seen, last_seen, max_level


def _top_ips(session: Session, condition, limit: int = 5) -> list[dict[str, Any]]:
    rows = session.execute(
        select(Alert.source_ip, func.count(Alert.id).label("cnt"))
        .where(condition, Alert.source_ip.is_not(None))
        .group_by(Alert.source_ip)
        .order_by(func.count(Alert.id).desc())
        .limit(limit)
    ).all()
    return [{"ip": str(ip), "count": int(cnt)} for ip, cnt in rows]


def _samples(session: Session, condition, limit: int = 20) -> list[Alert]:
    return list(
        session.scalars(
            select(Alert)
            .where(condition)
            .order_by(Alert.alert_timestamp.desc())
            .limit(limit)
        ).all()
    )


def _paths_and_tokens(samples: list[Alert], tokens: tuple[str, ...]) -> tuple[list[str], dict[str, int]]:
    raw_paths = [(a.request_path or "") for a in samples]
    decoded = [unquote(p) for p in raw_paths]
    counts = _token_counts(raw_paths + decoded, tokens)
    display = [unquote(p)[:200] for p in raw_paths[:5]]
    return display, counts


def discover_drafts(
    session: Session, *, days: int = 30, min_events: int = 5
) -> list[PatternDraft]:
    since = datetime.now(UTC) - timedelta(days=days)
    drafts: list[PatternDraft] = []

    def window():
        return Alert.alert_timestamp >= since

    # 1) SSH authentication failure bursts (brute-force behavior).
    ssh_cond = or_(
        Alert.rule_id.in_(SSH_FAIL_RULES),
        (Alert.decoder_name == "sshd") & Alert.rule_description.ilike("%authentication failed%"),
    )
    count, first, last, max_level = _stats(session, ssh_cond & window())
    if count >= min_events:
        sample_rows = _samples(session, ssh_cond & window(), limit=50)
        drafts.append(PatternDraft(
            pattern_key="ssh-auth-failure-burst",
            name="Repeated SSH authentication failures",
            category="ssh_brute_force",
            detection_source="wazuh",
            target_engine="wazuh",
            risk_level=_risk(count, max_level),
            event_count=count, first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, ssh_cond & window()),
                "sample_alert_ids": [str(a.id) for a in sample_rows[:5]],
                "rule_ids": sorted({a.rule_id for a in sample_rows}), "max_rule_level": max_level,
                "sample_events": [
                    {"ts": a.alert_timestamp.isoformat() if a.alert_timestamp else None,
                     "srcip": str(a.source_ip) if a.source_ip else None}
                    for a in sample_rows
                ],
            },
        ))

    # 2) XSS payloads in web requests.
    xss_cond = or_(
        Alert.rule_id == "31105",
        *(_path_token_conditions(XSS_TOKENS)),
    )
    count, first, last, max_level = _stats(session, xss_cond & window())
    if count >= min_events:
        samples = _samples(session, xss_cond & window())
        paths, counts = _paths_and_tokens(samples, XSS_TOKENS)
        drafts.append(PatternDraft(
            pattern_key="web-xss-payloads", name="XSS payloads in web requests",
            category="xss", detection_source="nginx", target_engine="suricata",
            risk_level=_risk(count, max_level), event_count=count,
            first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, xss_cond & window()),
                "sample_alert_ids": [str(a.id) for a in samples[:5]],
                "sample_paths": paths, "tokens": counts,
                "rule_ids": sorted({a.rule_id for a in samples}), "max_rule_level": max_level,
            },
        ))

    # 3) SQL injection payloads.
    sqli_cond = or_(Alert.rule_id == "31103", *(_path_token_conditions(SQLI_TOKENS)))
    count, first, last, max_level = _stats(session, sqli_cond & window())
    if count >= min_events:
        samples = _samples(session, sqli_cond & window())
        paths, counts = _paths_and_tokens(samples, SQLI_TOKENS)
        drafts.append(PatternDraft(
            pattern_key="web-sqli-payloads", name="SQL injection payloads",
            category="sql_injection", detection_source="nginx", target_engine="suricata",
            risk_level=_risk(count, max_level), event_count=count,
            first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, sqli_cond & window()),
                "sample_alert_ids": [str(a.id) for a in samples[:5]],
                "sample_paths": paths, "tokens": counts,
                "rule_ids": sorted({a.rule_id for a in samples}), "max_rule_level": max_level,
            },
        ))

    # 4) Directory traversal attempts.
    trav_cond = or_(
        Alert.rule_id.in_(("31516", "31110")),
        *(_path_token_conditions(TRAVERSAL_TOKENS)),
    )
    count, first, last, max_level = _stats(session, trav_cond & window())
    if count >= min_events:
        samples = _samples(session, trav_cond & window())
        paths, counts = _paths_and_tokens(samples, TRAVERSAL_TOKENS)
        drafts.append(PatternDraft(
            pattern_key="web-traversal", name="Directory traversal attempts",
            category="directory_traversal", detection_source="nginx", target_engine="suricata",
            risk_level=_risk(count, max_level), event_count=count,
            first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, trav_cond & window()),
                "sample_alert_ids": [str(a.id) for a in samples[:5]],
                "sample_paths": paths, "tokens": counts,
                "rule_ids": sorted({a.rule_id for a in samples}), "max_rule_level": max_level,
            },
        ))

    # 5) Known scanner user-agents.
    scan_cond = Alert.rule_id == "100110"
    count, first, last, max_level = _stats(session, scan_cond & window())
    if count >= min_events:
        samples = _samples(session, scan_cond & window(), limit=50)
        raw_texts = [str(a.raw_alert or "")[:2000] for a in samples]
        counts = _token_counts(raw_texts, SCANNER_TOKENS)
        paths, _ = _paths_and_tokens(samples, SCANNER_TOKENS)
        drafts.append(PatternDraft(
            pattern_key="web-scanner-ua", name="Known vulnerability-scanner activity",
            category="web_scanning", detection_source="nginx", target_engine="suricata",
            risk_level=_risk(count, max_level), event_count=count,
            first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, scan_cond & window()),
                "sample_alert_ids": [str(a.id) for a in samples[:5]],
                "sample_paths": paths, "tokens": counts,
                "rule_ids": sorted({a.rule_id for a in samples}), "max_rule_level": max_level,
            },
        ))

    # 6) Port / directory enumeration bursts.
    scanburst_cond = Alert.rule_id == "100104"
    count, first, last, max_level = _stats(session, scanburst_cond & window())
    if count >= max(3, min_events // 2):
        samples = _samples(session, scanburst_cond & window(), limit=10)
        drafts.append(PatternDraft(
            pattern_key="network-port-scan-burst", name="Port / directory enumeration bursts",
            category="port_scanning", detection_source="suricata", target_engine="suricata",
            risk_level=_risk(count, max_level), event_count=count,
            first_seen=first, last_seen=last,
            evidence={
                "top_source_ips": _top_ips(session, scanburst_cond & window()),
                "sample_alert_ids": [str(a.id) for a in samples[:5]],
                "sample_paths": [unquote(a.request_path or "")[:200] for a in samples[:5]],
                "rule_ids": ["100104"], "max_rule_level": max_level,
            },
        ))

    return [_finalize_draft(draft, min_events=min_events) for draft in drafts]


def _path_token_conditions(tokens: tuple[str, ...]):
    conditions = []
    for token in tokens:
        conditions.append(Alert.request_path.ilike(f"%{token}%"))
        conditions.append(Alert.request_path.ilike(f"%{_urlencoded(token)}%"))
    return conditions


def _urlencoded(token: str) -> str:
    replacements = {"<": "%3c", ">": "%3e", " ": "%20", "(": "%28", ")": "%29", "=": "%3d"}
    result = token
    for raw, encoded in replacements.items():
        result = result.replace(raw, encoded)
    return result
