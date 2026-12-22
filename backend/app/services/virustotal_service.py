"""VirusTotal IP reputation service (Phase 16).

This service is the only place that turns a VirusTotal report into a
decision. Its rules are deliberately conservative:

* ``malicious_count >= threshold`` → ``malicious`` and *eligible for review*
  (never an automatic action),
* ``malicious_count < threshold`` → ``low_risk``,
* disabled / error / malformed / unknown → ``unknown`` + manual review.

An error or unknown value can never be reported as malicious and can never
trigger a block. The HTTP call is made only when the integration is enabled.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.integrations.virustotal import (
    VirusTotalClient,
    VirusTotalError,
)
from app.models.ip_reputation import IPReputationCache

logger = logging.getLogger("air.virustotal")

REPUTATION_MALICIOUS = "malicious"
REPUTATION_LOW_RISK = "low_risk"
REPUTATION_UNKNOWN = "unknown"


@dataclass(frozen=True)
class ReputationDecision:
    ip: str
    reputation: str
    malicious_count: int
    harmless_count: int
    suspicious_count: int
    threshold: int
    eligible_for_review: bool
    manual_review: bool
    source: str
    error_class: str | None
    checked_at: datetime
    payload_verdict: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["checked_at"] = self.checked_at.isoformat()
        return data


def classify(malicious_count: int, threshold: int) -> tuple[str, bool]:
    """Return ``(reputation, eligible_for_review)`` for a trusted count."""

    if malicious_count >= max(1, threshold):
        return REPUTATION_MALICIOUS, True
    return REPUTATION_LOW_RISK, False


def _unknown(
    ip: str,
    *,
    threshold: int,
    source: str,
    error_class: str | None,
) -> ReputationDecision:
    return ReputationDecision(
        ip=ip,
        reputation=REPUTATION_UNKNOWN,
        malicious_count=0,
        harmless_count=0,
        suspicious_count=0,
        threshold=threshold,
        eligible_for_review=False,
        manual_review=True,
        source=source,
        error_class=error_class,
        checked_at=datetime.now(UTC),
    )


def _from_row(row: IPReputationCache, *, threshold: int) -> ReputationDecision:
    if row.reputation == REPUTATION_UNKNOWN:
        return ReputationDecision(
            ip=str(row.ip_address),
            reputation=REPUTATION_UNKNOWN,
            malicious_count=int(row.malicious_count),
            harmless_count=int(row.harmless_count),
            suspicious_count=int(row.suspicious_count),
            threshold=threshold,
            eligible_for_review=False,
            manual_review=True,
            source="cache",
            error_class=row.error_class,
            checked_at=row.checked_at,
            payload_verdict=row.verdict,
        )
    reputation, eligible = classify(int(row.malicious_count), threshold)
    return ReputationDecision(
        ip=str(row.ip_address),
        reputation=reputation,
        malicious_count=int(row.malicious_count),
        harmless_count=int(row.harmless_count),
        suspicious_count=int(row.suspicious_count),
        threshold=threshold,
        eligible_for_review=eligible,
        manual_review=False,
        source="cache",
        error_class=row.error_class,
        checked_at=row.checked_at,
        payload_verdict=row.verdict,
    )


def _normalize_ip(ip: str | None) -> str | None:
    if ip is None:
        return None
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return None


def _upsert(
    session: Session,
    *,
    ip: str,
    malicious_count: int,
    harmless_count: int,
    suspicious_count: int,
    reputation: str,
    verdict: str | None,
    raw_stats: dict[str, Any] | None,
    error_class: str | None,
    ttl_seconds: int,
) -> IPReputationCache:
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ttl_seconds) if ttl_seconds > 0 else now
    row = session.scalar(
        select(IPReputationCache).where(IPReputationCache.ip_address == ip)
    )
    if row is None:
        row = IPReputationCache(ip_address=ip)
        session.add(row)
    row.malicious_count = malicious_count
    row.harmless_count = harmless_count
    row.suspicious_count = suspicious_count
    row.reputation = reputation
    row.verdict = verdict
    row.raw_stats = raw_stats
    row.error_class = error_class
    row.checked_at = now
    row.expires_at = expires_at
    session.flush()
    return row


def _cached_row(session: Session, ip: str, ttl_seconds: int) -> IPReputationCache | None:
    if ttl_seconds <= 0:
        return None
    row = session.scalar(
        select(IPReputationCache).where(IPReputationCache.ip_address == ip)
    )
    if row is None:
        return None
    if row.expires_at is not None and row.expires_at <= datetime.now(UTC):
        return None
    return row


def evaluate_ip(
    session: Session,
    ip: str | None,
    *,
    settings: Settings | None = None,
    client: VirusTotalClient | Any | None = None,
) -> ReputationDecision:
    """Return a reputation decision for ``ip`` without ever raising upstream errors."""

    settings = settings or get_settings()
    threshold = int(settings.virustotal_malicious_threshold)
    normalized = _normalize_ip(ip)
    if normalized is None:
        return _unknown(
            str(ip or ""),
            threshold=threshold,
            source="invalid",
            error_class="invalid_ip",
        )

    if not settings.virustotal_configured:
        return _unknown(
            normalized,
            threshold=threshold,
            source="disabled",
            error_class=None,
        )

    cached = _cached_row(session, normalized, int(settings.virustotal_cache_ttl_seconds))
    if cached is not None:
        return _from_row(cached, threshold=threshold)

    owns_client = client is None
    try:
        if client is None:
            client = VirusTotalClient.from_settings(settings)
        report = client.get_ip_report(normalized)
    except VirusTotalError as exc:
        logger.warning(
            "VirusTotal lookup failed ip=%s category=%s", normalized, exc.category.value
        )
        row = _upsert(
            session,
            ip=normalized,
            malicious_count=0,
            harmless_count=0,
            suspicious_count=0,
            reputation=REPUTATION_UNKNOWN,
            verdict=None,
            raw_stats=None,
            error_class=exc.category.value,
            ttl_seconds=min(int(settings.virustotal_cache_ttl_seconds), 300),
        )
        return _from_row(row, threshold=threshold)
    except Exception as exc:  # noqa: BLE001 - integration failure must not break callers
        logger.warning(
            "VirusTotal lookup crashed ip=%s error=%s", normalized, type(exc).__name__
        )
        row = _upsert(
            session,
            ip=normalized,
            malicious_count=0,
            harmless_count=0,
            suspicious_count=0,
            reputation=REPUTATION_UNKNOWN,
            verdict=None,
            raw_stats=None,
            error_class="unexpected_error",
            ttl_seconds=min(int(settings.virustotal_cache_ttl_seconds), 300),
        )
        return _from_row(row, threshold=threshold)
    finally:
        if owns_client and client is not None and hasattr(client, "close"):
            client.close()

    reputation, _eligible = classify(int(report.malicious_count), threshold)
    row = _upsert(
        session,
        ip=normalized,
        malicious_count=int(report.malicious_count),
        harmless_count=int(report.harmless_count),
        suspicious_count=int(report.suspicious_count),
        reputation=reputation,
        verdict=report.reputation,
        raw_stats=dict(report.raw_stats),
        error_class=None,
        ttl_seconds=int(settings.virustotal_cache_ttl_seconds),
    )
    return _from_row(row, threshold=threshold)


def cached_decision(
    session: Session,
    ip: str | None,
    *,
    settings: Settings | None = None,
) -> ReputationDecision:
    """Return the cached decision (or unknown) without any network call."""

    settings = settings or get_settings()
    threshold = int(settings.virustotal_malicious_threshold)
    normalized = _normalize_ip(ip)
    if normalized is None:
        return _unknown(
            str(ip or ""),
            threshold=threshold,
            source="invalid",
            error_class="invalid_ip",
        )
    row = session.scalar(
        select(IPReputationCache).where(IPReputationCache.ip_address == normalized)
    )
    if row is None:
        return _unknown(
            normalized,
            threshold=threshold,
            source="disabled" if not settings.virustotal_enabled else "not_checked",
            error_class=None,
        )
    return _from_row(row, threshold=threshold)
