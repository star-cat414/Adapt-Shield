"""Wazuh Indexer (OpenSearch) client for read-only alert search.

Queries are restricted to the configured Wazuh alert index pattern and are built as JSON
DSL objects; caller input is never interpolated into query strings.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import WAZUH_INDEX_PATTERN, Settings, get_settings
from app.integrations.wazuh.exceptions import (
    WazuhError,
    WazuhErrorCategory,
    invalid_request,
)
from app.integrations.wazuh.http import WazuhHttpClient

_ALERT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,159}$")
_MAX_PAGE_SIZE = 500


def validate_alert_id(alert_id: str) -> str:
    value = alert_id.strip()
    if not _ALERT_ID_PATTERN.fullmatch(value):
        raise invalid_request("The Wazuh alert identifier is not valid.")
    return value


def normalize_time_window(
    since: datetime,
    until: datetime,
    *,
    max_window_hours: int,
) -> tuple[datetime, datetime]:
    if since.tzinfo is None or until.tzinfo is None:
        raise invalid_request("Alert time filters must include a timezone.")
    if since >= until:
        raise invalid_request("The alert time window start must precede its end.")
    if until - since > timedelta(hours=max_window_hours):
        raise invalid_request(
            f"The alert time window must not exceed {max_window_hours} hours."
        )
    return since.astimezone(UTC), until.astimezone(UTC)


class WazuhIndexerClient(WazuhHttpClient):
    component = "Indexer"

    def __init__(
        self,
        *,
        alerts_index: str = "wazuh-alerts-*",
        max_window_hours: int = 24,
        **kwargs: Any,
    ) -> None:
        if not WAZUH_INDEX_PATTERN.fullmatch(alerts_index):
            raise invalid_request(
                "The configured Wazuh alert index pattern is not allowed."
            )
        super().__init__(**kwargs)
        self.alerts_index = alerts_index
        self.max_window_hours = max_window_hours

    @classmethod
    def from_settings(
        cls,
        settings: Settings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> "WazuhIndexerClient":
        settings = settings or get_settings()
        return cls(
            alerts_index=settings.wazuh_indexer_alerts_index,
            max_window_hours=settings.wazuh_sync_max_window_hours,
            base_url=settings.wazuh_indexer_url,
            username=settings.wazuh_indexer_username.get_secret_value(),
            password=settings.wazuh_indexer_password.get_secret_value(),
            verify=settings.wazuh_ssl_verify,
            ca_bundle=settings.wazuh_ca_bundle,
            connect_timeout=settings.wazuh_connect_timeout,
            read_timeout=settings.wazuh_read_timeout,
            transport=transport,
        )

    @property
    def _index_path(self) -> str:
        # The pattern is validated at startup; quote() is defence in depth.
        return quote(self.alerts_index, safe="*-_.")

    def get_cluster_info(self) -> dict[str, Any]:
        response = self._request("GET", "/", expected={200})
        payload = self._json(response)
        version = payload.get("version")
        return {
            "cluster_name": _optional_str(payload.get("cluster_name")),
            "version": _optional_str(version.get("number"))
            if isinstance(version, dict)
            else None,
        }

    def index_exists(self) -> bool:
        try:
            self._request(
                "HEAD",
                f"/{self._index_path}",
                expected={200},
            )
        except WazuhError as exc:
            if exc.category is WazuhErrorCategory.RESOURCE_NOT_FOUND:
                return False
            raise
        return True

    def search_alerts(
        self,
        *,
        since: datetime,
        until: datetime,
        limit: int = 100,
        offset: int = 0,
        min_level: int | None = None,
        max_level: int | None = None,
        agent_name: str | None = None,
        rule_id: str | None = None,
        sort_order: str = "desc",
    ) -> tuple[int, list[dict[str, Any]]]:
        since, until = normalize_time_window(
            since,
            until,
            max_window_hours=self.max_window_hours,
        )
        if not 1 <= limit <= _MAX_PAGE_SIZE:
            raise invalid_request(f"Alert page size must be between 1 and {_MAX_PAGE_SIZE}.")
        if offset < 0:
            raise invalid_request("Alert page offset must not be negative.")
        if sort_order not in {"asc", "desc"}:
            raise invalid_request("Alert sort order must be 'asc' or 'desc'.")
        if min_level is not None and not 0 <= min_level <= 15:
            raise invalid_request("Minimum rule level must be between 0 and 15.")
        if max_level is not None and not 0 <= max_level <= 15:
            raise invalid_request("Maximum rule level must be between 0 and 15.")
        if min_level is not None and max_level is not None and min_level > max_level:
            raise invalid_request("Minimum rule level must not exceed the maximum.")

        filters: list[dict[str, Any]] = [
            {
                "range": {
                    "@timestamp": {
                        "gte": since.isoformat(),
                        "lte": until.isoformat(),
                    }
                }
            }
        ]
        if min_level is not None or max_level is not None:
            level_range: dict[str, int] = {}
            if min_level is not None:
                level_range["gte"] = min_level
            if max_level is not None:
                level_range["lte"] = max_level
            filters.append({"range": {"rule.level": level_range}})
        if agent_name:
            filters.append({"term": {"agent.name": agent_name.strip()}})
        if rule_id:
            filters.append({"term": {"rule.id": rule_id.strip()}})

        body = {
            "size": limit,
            "from": offset,
            "track_total_hits": True,
            "sort": [
                {
                    "@timestamp": {
                        "order": sort_order,
                        "unmapped_type": "date",
                    }
                }
            ],
            "query": {"bool": {"filter": filters}},
        }

        try:
            response = self._request(
                "POST",
                f"/{self._index_path}/_search",
                expected={200},
                json=body,
            )
        except WazuhError as exc:
            if exc.category is WazuhErrorCategory.RESOURCE_NOT_FOUND:
                raise _index_not_found(self.alerts_index) from exc
            raise

        payload = self._json(response)
        hits = payload.get("hits")
        if not isinstance(hits, dict):
            raise _invalid_search_response()
        total = hits.get("total")
        if isinstance(total, dict):
            total = total.get("value")
        if not isinstance(total, int) or total < 0:
            raise _invalid_search_response()
        raw_hits = hits.get("hits")
        if not isinstance(raw_hits, list):
            raise _invalid_search_response()
        return total, [hit for hit in raw_hits if isinstance(hit, dict)]

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        alert_id = validate_alert_id(alert_id)
        body = {
            "size": 1,
            "track_total_hits": False,
            "query": {"ids": {"values": [alert_id]}},
        }
        try:
            response = self._request(
                "POST",
                f"/{self._index_path}/_search",
                expected={200},
                json=body,
            )
        except WazuhError as exc:
            if exc.category is WazuhErrorCategory.RESOURCE_NOT_FOUND:
                raise _index_not_found(self.alerts_index) from exc
            raise

        payload = self._json(response)
        hits = payload.get("hits")
        raw_hits = hits.get("hits") if isinstance(hits, dict) else None
        if not isinstance(raw_hits, list):
            raise _invalid_search_response()
        if not raw_hits or not isinstance(raw_hits[0], dict):
            raise WazuhError(
                "The requested Wazuh alert was not found.",
                category=WazuhErrorCategory.RESOURCE_NOT_FOUND,
            )
        return raw_hits[0]


def default_window(*, lookback_minutes: int, now: datetime | None = None) -> tuple[datetime, datetime]:
    until = (now or datetime.now(UTC)).astimezone(UTC)
    return until - timedelta(minutes=lookback_minutes), until


def _index_not_found(index: str) -> WazuhError:
    return WazuhError(
        f"The configured Wazuh alert index pattern '{index}' is not available.",
        category=WazuhErrorCategory.INDEX_NOT_FOUND,
    )


def _invalid_search_response() -> WazuhError:
    return WazuhError(
        "The Wazuh Indexer returned an unexpected search response.",
        category=WazuhErrorCategory.INVALID_RESPONSE,
    )


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:256] if text else None
