"""Unit tests for the Wazuh clients and alert normalization.

These tests use ``httpx.MockTransport`` and never touch a real Wazuh deployment or database.
"""

from __future__ import annotations

import json
import ssl
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from app.integrations.wazuh.exceptions import WazuhError, WazuhErrorCategory
from app.integrations.wazuh.indexer import WazuhIndexerClient
from app.integrations.wazuh.manager import WazuhManagerClient
from app.integrations.wazuh.normalization import (
    InvalidWazuhAlert,
    normalize_wazuh_alert,
    severity_for_level,
)


def sample_hit(alert_id: str = "1700000000.123456", level: int = 10) -> dict[str, Any]:
    return {
        "_index": "wazuh-alerts-4.x-2026.12.09",
        "_id": "doc-abc",
        "_source": {
            "@timestamp": "2026-12-09T10:11:12.123Z",
            "id": alert_id,
            "rule": {
                "id": "5710",
                "level": level,
                "description": "sshd: brute force trying to get access to the system",
                "groups": ["syslog", "sshd", "authentication_failures"],
            },
            "agent": {"id": "001", "name": "ubuntu-agent", "ip": "192.168.56.10"},
            "manager": {"name": "wazuh-manager"},
            "decoder": {"name": "sshd"},
            "data": {
                "srcip": "203.0.113.50",
                "dstip": "192.168.56.10",
                "srcport": 51000,
                "dstport": 22,
                "protocol": "TCP",
            },
            "location": "/var/log/auth.log",
            "full_log": "Failed password for invalid user admin",
        },
    }


def manager_client(handler: Any) -> WazuhManagerClient:
    return WazuhManagerClient(
        base_url="https://wazuh.example:55000",
        username="manager-user",
        password="manager-password",
        transport=httpx.MockTransport(handler),
    )


def indexer_client(handler: Any, *, alerts_index: str = "wazuh-alerts-*") -> WazuhIndexerClient:
    return WazuhIndexerClient(
        alerts_index=alerts_index,
        base_url="https://wazuh.example:9200",
        username="indexer-user",
        password="indexer-password",
        transport=httpx.MockTransport(handler),
    )


def test_manager_authenticates_once_and_normalizes_agents() -> None:
    state = {"auth": 0, "info": 0, "agents": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            state["auth"] += 1
            assert request.headers["authorization"].startswith("Basic ")
            return httpx.Response(200, json={"data": {"token": "manager-token"}})
        assert request.headers["authorization"] == "Bearer manager-token"
        if request.url.path == "/manager/info":
            state["info"] += 1
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "version": "v4.14.5",
                                "revision": "abc",
                                "hostname": "wazuh-manager",
                                "type": "server",
                                "cluster": {"enabled": False},
                            }
                        ]
                    }
                },
            )
        if request.url.path == "/agents":
            state["agents"] += 1
            assert request.url.params["limit"] == "25"
            assert request.url.params["offset"] == "0"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "total_affected_items": 1,
                        "affected_items": [
                            {
                                "id": "001",
                                "name": "ubuntu-agent",
                                "ip": "192.168.56.10",
                                "status": "active",
                                "version": "Wazuh v4.14.5",
                                "os": {
                                    "name": "Ubuntu",
                                    "version": "24.04",
                                    "platform": "ubuntu",
                                },
                                "lastKeepAlive": "2026-12-09T10:00:00Z",
                                "group": ["default"],
                                "node_name": "node01",
                                "manager": "wazuh-manager",
                            }
                        ],
                    }
                },
            )
        raise AssertionError(f"Unexpected path {request.url.path}")

    with manager_client(handler) as client:
        info = client.get_info()
        agents, total = client.list_agents(limit=25, offset=0)

    assert state == {"auth": 1, "info": 1, "agents": 1}
    assert info["version"] == "v4.14.5"
    assert info["cluster_enabled"] is False
    assert total == 1
    assert agents[0]["id"] == "001"
    assert agents[0]["os_name"] == "Ubuntu"
    assert agents[0]["groups"] == ["default"]


def test_manager_refreshes_an_expired_token_once() -> None:
    state = {"auth": 0, "info": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            state["auth"] += 1
            return httpx.Response(
                200, json={"data": {"token": f"token-{state['auth']}"}}
            )
        state["info"] += 1
        if state["info"] == 1:
            return httpx.Response(401, json={"title": "Unauthorized"})
        assert request.headers["authorization"] == "Bearer token-2"
        return httpx.Response(
            200,
            json={"data": {"affected_items": [{"version": "v4.14.5"}]}},
        )

    with manager_client(handler) as client:
        assert client.get_info()["version"] == "v4.14.5"

    assert state == {"auth": 2, "info": 2}


def test_manager_maps_authentication_rate_limit_and_transport_errors() -> None:
    def unauthorized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    with manager_client(unauthorized) as client:
        with pytest.raises(WazuhError) as auth_error:
            client.get_info()
    assert auth_error.value.category is WazuhErrorCategory.AUTHENTICATION_FAILED
    assert auth_error.value.status_code == 502

    state = {"auth": 0}

    def rate_limited(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            state["auth"] += 1
            return httpx.Response(200, json={"data": {"token": "token"}})
        return httpx.Response(429, headers={"Retry-After": "7"})

    with manager_client(rate_limited) as client:
        with pytest.raises(WazuhError) as rate_error:
            client.get_info()
    assert rate_error.value.category is WazuhErrorCategory.RATE_LIMITED
    assert rate_error.value.headers == {"Retry-After": "7"}

    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with manager_client(unreachable) as client:
        with pytest.raises(WazuhError) as connect_error:
            client.get_info()
    assert connect_error.value.category is WazuhErrorCategory.CONNECTION_REFUSED


def test_manager_maps_nested_tls_verification_failure() -> None:
    def untrusted_certificate(request: httpx.Request) -> httpx.Response:
        try:
            raise ssl.SSLCertVerificationError(
                "certificate verify failed: self-signed certificate"
            )
        except ssl.SSLCertVerificationError as ssl_error:
            # Mirror httpx -> httpcore -> ssl nesting observed with a real connection.
            inner = httpx.ConnectError("connect failed", request=request)
            inner.__cause__ = ssl_error
            raise httpx.ConnectError("connect failed", request=request) from inner

    with manager_client(untrusted_certificate) as client:
        with pytest.raises(WazuhError) as tls_error:
            client.get_info()
    assert tls_error.value.category is WazuhErrorCategory.TLS_ERROR
    assert tls_error.value.status_code == 502


def test_manager_rejects_invalid_agent_ids() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("No request should be sent for an invalid agent ID.")

    with manager_client(handler) as client:
        with pytest.raises(WazuhError) as error:
            client.get_agent("../../etc/passwd")
    assert error.value.category is WazuhErrorCategory.INVALID_REQUEST


def test_indexer_search_builds_a_restricted_structured_query() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        assert request.headers["authorization"].startswith("Basic ")
        return httpx.Response(
            200,
            json={
                "hits": {
                    "total": {"value": 1},
                    "hits": [sample_hit()],
                }
            },
        )

    since = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)
    until = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)

    with indexer_client(handler) as client:
        total, hits = client.search_alerts(
            since=since,
            until=until,
            limit=50,
            offset=10,
            min_level=7,
            max_level=15,
            agent_name="ubuntu-agent",
            rule_id="5710",
            sort_order="asc",
        )

    assert total == 1
    assert len(hits) == 1
    assert captured["path"] == "/wazuh-alerts-*/_search"
    body = captured["body"]
    assert body["size"] == 50
    assert body["from"] == 10
    assert body["sort"][0]["@timestamp"]["order"] == "asc"
    filters = body["query"]["bool"]["filter"]
    assert filters[0]["range"]["@timestamp"]["gte"].startswith("2026-12-09T09:00:00")
    assert filters[1]["range"]["rule.level"] == {"gte": 7, "lte": 15}
    assert filters[2] == {"term": {"agent.name": "ubuntu-agent"}}
    assert filters[3] == {"term": {"rule.id": "5710"}}


def test_indexer_rejects_unrestricted_index_patterns_and_invalid_windows() -> None:
    with pytest.raises(WazuhError):
        WazuhIndexerClient(
            alerts_index="*",
            base_url="https://wazuh.example:9200",
            username="user",
            password="password",
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"hits": {"total": 0, "hits": []}})

    with indexer_client(handler) as client:
        with pytest.raises(WazuhError):
            client.search_alerts(
                since=datetime(2026, 12, 9, 9, 0),
                until=datetime(2026, 12, 9, 10, 0),
            )
        with pytest.raises(WazuhError):
            client.search_alerts(
                since=datetime(2026, 12, 8, 0, 0, tzinfo=UTC),
                until=datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
            )


def test_indexer_maps_missing_index_and_missing_alert() -> None:
    def missing_index(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404,
            json={"error": {"type": "index_not_found_exception"}},
        )

    with indexer_client(missing_index) as client:
        with pytest.raises(WazuhError) as error:
            client.search_alerts(
                since=datetime(2026, 12, 9, 9, 0, tzinfo=UTC),
                until=datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
            )
        assert error.value.category is WazuhErrorCategory.INDEX_NOT_FOUND

        with pytest.raises(WazuhError) as alert_error:
            client.get_alert("abc123")
        assert alert_error.value.category is WazuhErrorCategory.INDEX_NOT_FOUND

    def empty_search(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"hits": {"total": 0, "hits": []}})

    with indexer_client(empty_search) as client:
        with pytest.raises(WazuhError) as error:
            client.get_alert("abc123")
    assert error.value.category is WazuhErrorCategory.RESOURCE_NOT_FOUND


def test_indexer_reports_malformed_search_responses() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    with indexer_client(handler) as client:
        with pytest.raises(WazuhError) as error:
            client.search_alerts(
                since=datetime(2026, 12, 9, 9, 0, tzinfo=UTC),
                until=datetime(2026, 12, 9, 10, 0, tzinfo=UTC),
            )
    assert error.value.category is WazuhErrorCategory.INVALID_RESPONSE


def test_normalization_maps_fields_and_preserves_raw_json() -> None:
    hit = sample_hit(level=10)
    raw_before = json.loads(json.dumps(hit["_source"]))

    alert = normalize_wazuh_alert(hit)

    assert alert.wazuh_alert_id == "1700000000.123456"
    assert alert.rule_id == "5710"
    assert alert.rule_level == 10
    assert alert.source_ip == "203.0.113.50"
    assert alert.destination_ip == "192.168.56.10"
    assert alert.source_port == 51000
    assert alert.destination_port == 22
    assert alert.protocol == "tcp"
    assert alert.agent_name == "ubuntu-agent"
    assert alert.manager_name == "wazuh-manager"
    assert alert.decoder_name == "sshd"
    assert alert.alert_timestamp == datetime(2026, 12, 9, 10, 11, 12, 123000, tzinfo=UTC)
    assert alert.raw_alert == raw_before
    assert alert.raw_alert is not hit["_source"]
    assert severity_for_level(alert.rule_level) == "high"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda hit: hit.pop("_source"),
        lambda hit: hit["_source"].pop("rule"),
        lambda hit: hit["_source"]["rule"].update({"level": 99}),
        lambda hit: hit["_source"].update({"@timestamp": "not-a-date"}),
        lambda hit: (
            hit["_source"].update({"id": ""}),
            hit.update({"_id": ""}),
        ),
    ],
)
def test_normalization_rejects_malformed_documents(mutate: Any) -> None:
    hit = sample_hit()
    mutate(hit)
    with pytest.raises(InvalidWazuhAlert):
        normalize_wazuh_alert(hit)


def test_severity_mapping_uses_wazuh_levels() -> None:
    assert [severity_for_level(level) for level in (0, 3, 4, 7, 8, 11, 12, 15)] == [
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]
