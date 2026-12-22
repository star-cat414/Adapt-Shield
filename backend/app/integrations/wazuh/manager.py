"""Wazuh Manager API client (port 55000).

Only the Manager endpoints needed by Phase 4 are implemented: authentication, manager
information and read-only agent listing/detail. No active-response or configuration-changing
endpoint is exposed.
"""

from __future__ import annotations

import re
import threading
import time
from typing import Any

import httpx

from app.core.config import Settings, get_settings
from app.integrations.wazuh.exceptions import (
    WazuhError,
    WazuhErrorCategory,
    invalid_request,
    invalid_response,
)
from app.integrations.wazuh.http import WazuhHttpClient

_AGENT_ID_PATTERN = re.compile(r"^\d{3,10}$")
_TOKEN_TTL_SECONDS = 600

_SHARED_MANAGER_CLIENT: WazuhManagerClient | None = None
_SHARED_MANAGER_LOCK = threading.Lock()


def get_shared_manager_client(
    settings: Settings | None = None,
) -> WazuhManagerClient:
    """Process-wide Manager client.

    Reusing one client keeps the Bearer token (cached in-client) and the
    httpx connection pool warm, instead of paying a fresh authenticate
    round-trip and TCP/TLS setup on every probe or request.
    """
    global _SHARED_MANAGER_CLIENT
    with _SHARED_MANAGER_LOCK:
        if _SHARED_MANAGER_CLIENT is None:
            _SHARED_MANAGER_CLIENT = WazuhManagerClient.from_settings(settings)
        return _SHARED_MANAGER_CLIENT


def validate_agent_id(agent_id: str) -> str:
    value = agent_id.strip()
    if not _AGENT_ID_PATTERN.fullmatch(value):
        raise invalid_request("Agent identifiers must be numeric Wazuh agent IDs.")
    return value


class WazuhManagerClient(WazuhHttpClient):
    component = "Manager"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._token: str | None = None
        self._token_expires_at = 0.0
        self._token_lock = threading.Lock()

    @classmethod
    def from_settings(
        cls,
        settings: Settings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> "WazuhManagerClient":
        settings = settings or get_settings()
        return cls(
            base_url=settings.wazuh_manager_url,
            username=settings.wazuh_manager_username.get_secret_value(),
            password=settings.wazuh_manager_password.get_secret_value(),
            verify=settings.wazuh_ssl_verify,
            ca_bundle=settings.wazuh_ca_bundle,
            connect_timeout=settings.wazuh_connect_timeout,
            read_timeout=settings.wazuh_read_timeout,
            transport=transport,
        )

    def _token_value(self) -> str:
        with self._token_lock:
            if self._token and time.monotonic() < self._token_expires_at:
                return self._token

            response = self._request(
                "POST",
                "/security/user/authenticate",
                expected={200},
            )
            payload = self._json(response)
            data = payload.get("data")
            token = data.get("token") if isinstance(data, dict) else None
            if not isinstance(token, str) or not token:
                raise invalid_response(self.component)

            # Wazuh access tokens are short-lived. Refresh before the documented
            # 15-minute expiry instead of decoding untrusted token contents.
            self._token = token
            self._token_expires_at = time.monotonic() + _TOKEN_TTL_SECONDS
            return token

    def _invalidate_token(self) -> None:
        with self._token_lock:
            self._token = None
            self._token_expires_at = 0.0

    def _authorized_request(
        self,
        method: str,
        path: str,
        *,
        expected: set[int] | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        try:
            token = self._token_value()
            return self._request(
                method,
                path,
                expected=expected,
                headers={"Authorization": f"Bearer {token}"},
                **kwargs,
            )
        except WazuhError as exc:
            if exc.category is not WazuhErrorCategory.AUTHENTICATION_FAILED:
                raise
            # A cached token can expire between requests. Retry once with a new token.
            self._invalidate_token()
            token = self._token_value()
            return self._request(
                method,
                path,
                expected=expected,
                headers={"Authorization": f"Bearer {token}"},
                **kwargs,
            )

    def get_info(self) -> dict[str, Any]:
        response = self._authorized_request("GET", "/manager/info", expected={200})
        item = _first_affected_item(self._json(response), self.component)
        return {
            "version": _optional_str(item.get("version")),
            "revision": _optional_str(item.get("revision")),
            "hostname": _optional_str(item.get("hostname")),
            "type": _optional_str(item.get("type")),
            "cluster_enabled": bool(item.get("cluster", {}).get("enabled"))
            if isinstance(item.get("cluster"), dict)
            else None,
        }

    def list_agents(
        self,
        *,
        limit: int,
        offset: int,
        status: str | None = None,
        search: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        params: dict[str, Any] = {
            "limit": limit,
            "offset": offset,
            "sort": "+id",
        }
        if status:
            params["status"] = status
        if search:
            params["search"] = search.strip()

        response = self._authorized_request(
            "GET",
            "/agents",
            expected={200},
            params=params,
        )
        payload = self._json(response)
        data = payload.get("data")
        if not isinstance(data, dict):
            raise invalid_response(self.component)

        items = data.get("affected_items")
        total = data.get("total_affected_items")
        if not isinstance(items, list) or not isinstance(total, int):
            raise invalid_response(self.component)
        return [normalize_agent(item) for item in items if isinstance(item, dict)], total

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        agent_id = validate_agent_id(agent_id)
        response = self._authorized_request(
            "GET",
            f"/agents/{agent_id}",
            expected={200},
        )
        item = _first_affected_item(self._json(response), self.component)
        return normalize_agent(item)


def _first_affected_item(payload: dict[str, Any], component: str) -> dict[str, Any]:
    data = payload.get("data")
    items = data.get("affected_items") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        raise invalid_response(component)
    return items[0]


def normalize_agent(item: dict[str, Any]) -> dict[str, Any]:
    os_info = item.get("os") if isinstance(item.get("os"), dict) else {}
    groups = item.get("group")
    if isinstance(groups, str):
        groups = [groups]

    return {
        "id": _optional_str(item.get("id")) or "",
        "name": _optional_str(item.get("name")),
        "ip": _optional_str(item.get("ip")),
        "status": _optional_str(item.get("status")),
        "version": _optional_str(item.get("version")),
        "os_name": _optional_str(os_info.get("name")),
        "os_version": _optional_str(os_info.get("version")),
        "os_platform": _optional_str(os_info.get("platform")),
        "last_keep_alive": _optional_str(item.get("lastKeepAlive")),
        "groups": [str(group) for group in groups if isinstance(group, str)]
        if isinstance(groups, list)
        else [],
        "node_name": _optional_str(item.get("node_name")),
        "manager": _optional_str(item.get("manager")),
    }


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:256] if text else None
