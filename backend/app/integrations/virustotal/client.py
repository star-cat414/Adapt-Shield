"""Minimal VirusTotal v3 IP-address client (Phase 16).

Only the backend calls VirusTotal. The API key is sent in the ``x-apikey``
header, TLS verification stays on, requests are bounded by a timeout and a
small retry budget, and every failure maps to a safe error category. This
module never logs the key or the raw response body.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from app.integrations.virustotal.exceptions import (
    VirusTotalError,
    VirusTotalErrorCategory,
    invalid_response,
    not_configured,
)

_RETRYABLE_STATUS = {500, 502, 503, 504}


@dataclass(frozen=True)
class VirusTotalIPReport:
    ip: str
    malicious_count: int
    harmless_count: int
    suspicious_count: int
    reputation: str | None
    checked_at: datetime
    raw_stats: dict[str, int]


def _non_negative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise invalid_response(field)
    return value


def _parse_report(ip: str, payload: Any) -> VirusTotalIPReport:
    if not isinstance(payload, dict):
        raise invalid_response("root")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise invalid_response("data")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        raise invalid_response("attributes")
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        raise invalid_response("last_analysis_stats")

    malicious = _non_negative_int(stats.get("malicious", 0), "malicious")
    harmless = _non_negative_int(stats.get("harmless", 0), "harmless")
    suspicious = _non_negative_int(stats.get("suspicious", 0), "suspicious")

    reputation = attributes.get("reputation")
    if reputation is not None and not isinstance(reputation, int):
        reputation = None

    return VirusTotalIPReport(
        ip=ip,
        malicious_count=malicious,
        harmless_count=harmless,
        suspicious_count=suspicious,
        reputation=str(reputation) if reputation is not None else None,
        checked_at=datetime.now(UTC),
        raw_stats={
            "malicious": malicious,
            "harmless": harmless,
            "suspicious": suspicious,
        },
    )


class VirusTotalClient:
    """Synchronous VirusTotal client consistent with the rest of the backend."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        timeout: float = 10.0,
        max_attempts: int = 2,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_key.strip():
            raise not_configured()
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._max_attempts = max(1, max_attempts)
        self._client = httpx.Client(
            timeout=timeout,
            verify=True,
            headers={
                "Accept": "application/json",
                "x-apikey": self._api_key,
                "User-Agent": "AIR-System/0.1 (backend)",
            },
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "VirusTotalClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @classmethod
    def from_settings(cls, settings: object) -> "VirusTotalClient":
        if not getattr(settings, "virustotal_configured", False):
            raise not_configured()
        return cls(
            base_url=str(getattr(settings, "virustotal_api_url")),
            api_key=str(getattr(settings, "virustotal_api_key").get_secret_value()),
            timeout=float(getattr(settings, "virustotal_timeout_seconds")),
            max_attempts=int(getattr(settings, "virustotal_max_attempts")),
        )

    def get_ip_report(self, ip: str) -> VirusTotalIPReport:
        try:
            normalized = str(ipaddress.ip_address(ip.strip()))
        except ValueError as exc:
            raise invalid_response("ip_address") from exc

        url = f"{self._base_url}/ip_addresses/{normalized}"
        last_error: VirusTotalError | None = None
        for attempt in range(1, self._max_attempts + 1):
            try:
                response = self._client.get(url)
            except httpx.TimeoutException as exc:
                last_error = VirusTotalError(
                    "VirusTotal request timed out.",
                    category=VirusTotalErrorCategory.TIMEOUT,
                )
                if attempt < self._max_attempts:
                    time.sleep(0)
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                raise VirusTotalError(
                    "VirusTotal transport error.",
                    category=VirusTotalErrorCategory.API_ERROR,
                ) from exc

            if response.status_code in _RETRYABLE_STATUS:
                last_error = VirusTotalError(
                    f"VirusTotal returned HTTP {response.status_code}.",
                    category=VirusTotalErrorCategory.API_ERROR,
                )
                if attempt < self._max_attempts:
                    continue
                raise last_error
            if response.status_code == 429:
                raise VirusTotalError(
                    "VirusTotal rate limit exceeded.",
                    category=VirusTotalErrorCategory.RATE_LIMITED,
                )
            if response.status_code in {401, 403}:
                raise VirusTotalError(
                    "VirusTotal rejected the API key.",
                    category=VirusTotalErrorCategory.UNAUTHORIZED,
                )
            if response.status_code == 404:
                raise VirusTotalError(
                    "VirusTotal has no report for this IP.",
                    category=VirusTotalErrorCategory.NOT_FOUND,
                )
            if response.status_code >= 400:
                raise VirusTotalError(
                    f"VirusTotal returned HTTP {response.status_code}.",
                    category=VirusTotalErrorCategory.API_ERROR,
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise invalid_response("json") from exc
            return _parse_report(normalized, payload)

        # Defensive: the loop always returns or raises.
        raise last_error or VirusTotalError(
            "VirusTotal request failed.",
            category=VirusTotalErrorCategory.API_ERROR,
        )
