"""Shared HTTP plumbing for Wazuh Manager and Indexer clients.

The clients are synchronous because the Phase 1-3 backend uses synchronous SQLAlchemy
sessions. Bounded retries only cover transient transport and 5xx failures; authentication
failures and client errors fail immediately.
"""

from __future__ import annotations

import logging
import socket
import ssl
import time
from typing import Any

import httpx

from app.integrations.wazuh.exceptions import (
    WazuhError,
    WazuhErrorCategory,
    invalid_response,
    not_configured,
)

logger = logging.getLogger("air.wazuh")

_RETRYABLE_STATUS = {502, 503, 504}
_MAX_ATTEMPTS = 3


class WazuhHttpClient:
    """Base client with TLS verification, timeouts, retries and safe error mapping."""

    component = "API"

    def __init__(
        self,
        *,
        base_url: str,
        username: str,
        password: str,
        verify: bool = True,
        ca_bundle: str | None = None,
        connect_timeout: float = 10.0,
        read_timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url:
            raise not_configured(self.component)
        if not username or not password:
            raise not_configured(self.component)

        self._base_url = base_url.rstrip("/")
        self._verify: bool | str = ca_bundle or verify
        self._timeout = httpx.Timeout(read_timeout, connect=connect_timeout)
        self._auth = httpx.BasicAuth(username, password)
        self._client = httpx.Client(
            base_url=self._base_url,
            verify=self._verify,
            timeout=self._timeout,
            transport=transport,
            headers={"Accept": "application/json"},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "WazuhHttpClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        expected: set[int] | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send a request with at most two bounded retries for transient failures."""

        expected = expected or {200}
        last_error: WazuhError | None = None

        headers = dict(kwargs.pop("headers", {}) or {})
        # Use HTTP Basic auth unless the caller supplies a Bearer token.
        if "authorization" not in {key.lower() for key in headers}:
            kwargs.setdefault("auth", self._auth)

        for attempt in range(_MAX_ATTEMPTS):
            try:
                response = self._client.request(method, path, headers=headers, **kwargs)
            except httpx.TimeoutException:
                last_error = WazuhError(
                    f"The Wazuh {self.component} did not respond before the timeout.",
                    category=WazuhErrorCategory.TIMEOUT,
                )
            except httpx.ConnectError as exc:
                # httpx wraps the real cause as httpx.ConnectError ->
                # httpcore.ConnectError -> ssl.SSLError / socket.gaierror, so walk the
                # chain instead of inspecting only the immediate cause.
                if _find_in_cause_chain(exc, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
                    category = WazuhErrorCategory.TLS_ERROR
                    message = (
                        f"TLS verification failed for the Wazuh {self.component}. "
                        "Install the trusted CA with WAZUH_CA_BUNDLE."
                    )
                elif _find_in_cause_chain(exc, socket.gaierror):
                    category = WazuhErrorCategory.DNS_ERROR
                    message = f"The Wazuh {self.component} host could not be resolved."
                else:
                    category = WazuhErrorCategory.CONNECTION_REFUSED
                    message = f"The Wazuh {self.component} could not be reached."
                last_error = WazuhError(message, category=category)
            except httpx.HTTPError:
                last_error = WazuhError(
                    f"Communication with the Wazuh {self.component} failed.",
                    category=WazuhErrorCategory.CONNECTION_REFUSED,
                )
            else:
                if response.status_code in _RETRYABLE_STATUS and attempt < _MAX_ATTEMPTS - 1:
                    last_error = self._status_error(response)
                    time.sleep(0.2 * (attempt + 1))
                    continue
                self._raise_for_status(response)
                if response.status_code not in expected:
                    raise invalid_response(self.component)
                return response

            if attempt < _MAX_ATTEMPTS - 1:
                time.sleep(0.2 * (attempt + 1))

        assert last_error is not None
        raise last_error

    def _status_error(self, response: httpx.Response) -> WazuhError:
        status = response.status_code
        if status == 401:
            return WazuhError(
                f"Authentication to the Wazuh {self.component} failed.",
                category=WazuhErrorCategory.AUTHENTICATION_FAILED,
            )
        if status == 403:
            return WazuhError(
                f"The Wazuh {self.component} denied the configured credentials.",
                category=WazuhErrorCategory.FORBIDDEN,
            )
        if status == 404:
            return WazuhError(
                f"The requested Wazuh {self.component} resource was not found.",
                category=WazuhErrorCategory.RESOURCE_NOT_FOUND,
            )
        if status == 429:
            retry_after = _retry_after(response)
            return WazuhError(
                f"The Wazuh {self.component} is rate limiting requests.",
                category=WazuhErrorCategory.RATE_LIMITED,
                retry_after=retry_after,
            )
        if status >= 500:
            return WazuhError(
                f"The Wazuh {self.component} reported a server error.",
                category=WazuhErrorCategory.SERVER_ERROR,
            )
        return WazuhError(
            f"The Wazuh {self.component} rejected the request.",
            category=WazuhErrorCategory.INVALID_RESPONSE,
        )

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.status_code >= 400:
            raise self._status_error(response)

    def _json(self, response: httpx.Response) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError:
            raise invalid_response(self.component) from None
        if not isinstance(payload, dict):
            raise invalid_response(self.component)
        return payload


def _find_in_cause_chain(
    exc: BaseException, target: type[BaseException]
) -> BaseException | None:
    """Return the first exception of ``target`` type in the wrappers' cause chain."""

    seen: set[int] = set()
    node: BaseException | None = exc
    while node is not None and id(node) not in seen:
        seen.add(id(node))
        if isinstance(node, target):
            return node
        node = node.__cause__ or node.__context__
    return None


def _retry_after(response: httpx.Response) -> int | None:
    try:
        value = int(response.headers.get("retry-after", ""))
    except ValueError:
        return None
    return value if value >= 0 else None


def merge_timeout_message(component: str) -> str:
    return f"The Wazuh {component} did not respond in time."
