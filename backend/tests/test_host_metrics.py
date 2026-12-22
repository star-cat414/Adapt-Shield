"""Host-metrics client/service tests (fake SSH transport, no network)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.integrations.host_metrics.client import (
    METRICS_COMMAND,
    HostMetricsClient,
)
from app.integrations.host_metrics.exceptions import HostMetricsError
from app.services.host_metrics_service import get_host_metrics

SAMPLE = {
    "success": True,
    "action": "metrics",
    "hostname": "Ubuntu",
    "timestamp": "2026-12-10T11:40:00+00:00",
    "cpu_percent": 6.1,
    "memory": {
        "total_bytes": 7783964672,
        "used_bytes": 3800932352,
        "available_bytes": 3983032320,
        "percent": 48.8,
    },
    "disk": {
        "path": "/",
        "total_bytes": 52590764032,
        "used_bytes": 28678696960,
        "available_bytes": 23912067072,
        "percent": 54.5,
    },
    "uptime_seconds": 22991.1,
    "network": {
        "interface": "enp0s3",
        "rx_bytes": 13553192,
        "tx_bytes": 4804339,
        "speed_mbps": 1000,
    },
}


class _FakeChannel:
    def recv_exit_status(self) -> int:
        return 0


class _FakeStream:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self.channel = _FakeChannel()

    def read(self) -> bytes:
        return self._payload


class _FakeStdin:
    class _Channel:
        @staticmethod
        def shutdown_write() -> None:
            pass

    channel = _Channel()

    def write(self, _data: str) -> None:
        pass

    def flush(self) -> None:
        pass


class FakeSSHClient:
    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def load_host_keys(self, path: str) -> None:
        self._state["known_hosts"] = path

    def set_missing_host_key_policy(self, policy: Any) -> None:
        self._state["policy"] = type(policy).__name__

    def connect(self, **kwargs: Any) -> None:
        self._state["connect_kwargs"] = kwargs
        if self._state.get("connect_error") is not None:
            raise self._state["connect_error"]

    def exec_command(
        self, command: str, timeout: float | None = None
    ) -> tuple[Any, Any, Any]:
        self._state.setdefault("commands", []).append(command)
        payload = self._state.get("payload", json.dumps(SAMPLE).encode())
        return _FakeStdin(), _FakeStream(payload), _FakeStream(b"")

    def close(self) -> None:
        pass


def make_client(state: dict[str, Any]) -> HostMetricsClient:
    return HostMetricsClient(
        host="ubuntu.example",
        port=22,
        username="ir-metrics",
        private_key_path="unused-key",
        known_hosts_file="unused-known-hosts",
        connect_timeout=5,
        command_timeout=5,
        client_factory=lambda: FakeSSHClient(state),
    )


def _settings(tmp_path: Path, **overrides: Any) -> Settings:
    key = tmp_path / "metrics-key"
    key.write_text("dummy")
    known = tmp_path / "known_hosts"
    known.write_text("dummy")
    values: dict[str, Any] = {
        "host_metrics_enabled": True,
        "host_metrics_ssh_username": "ir-metrics",
        "host_metrics_ssh_private_key_path": str(key),
        "ubuntu_ssh_host": "192.168.1.9",
        "ubuntu_ssh_known_hosts_file": str(known),
    }
    values.update(overrides)
    return Settings(**values)


def test_client_parses_metrics_with_fixed_command_and_reject_policy() -> None:
    state: dict[str, Any] = {}
    client = make_client(state)
    with client as connected:
        data = connected.get_metrics()
    assert state["commands"] == [METRICS_COMMAND]
    assert state["policy"] == "RejectPolicy"
    assert state["connect_kwargs"]["username"] == "ir-metrics"
    assert state["connect_kwargs"]["allow_agent"] is False
    assert state["connect_kwargs"]["look_for_keys"] is False
    assert data.hostname == "Ubuntu"
    assert data.cpu_percent == 6.1
    assert data.memory_percent == 48.8
    assert data.memory_used_bytes == 3800932352
    assert data.disk_percent == 54.5
    assert data.uptime_seconds == 22991.1
    assert data.network_interface == "enp0s3"
    assert data.network_speed_mbps == 1000


def test_client_invalid_response_and_helper_failure() -> None:
    state: dict[str, Any] = {"payload": b"not json at all"}
    with make_client(state) as connected:
        with pytest.raises(HostMetricsError) as excinfo:
            connected.get_metrics()
    assert excinfo.value.category.value == "invalid_response"

    failure = dict(SAMPLE)
    failure["success"] = False
    state2: dict[str, Any] = {"payload": json.dumps(failure).encode()}
    with make_client(state2) as connected:
        with pytest.raises(HostMetricsError) as excinfo2:
            connected.get_metrics()
    assert excinfo2.value.category.value == "helper_error"


def test_service_disabled_never_connects(tmp_path: Path) -> None:
    def boom_factory() -> Any:
        raise AssertionError("client factory must not be used while disabled")

    settings = _settings(tmp_path, host_metrics_enabled=False)
    client = HostMetricsClient(
        host="ubuntu.example",
        port=22,
        username="ir-metrics",
        private_key_path="unused",
        known_hosts_file="unused",
        client_factory=boom_factory,
    )
    dto = get_host_metrics(client, settings)
    assert dto.enabled is False
    assert dto.available is False
    assert dto.error_category == "disabled"


def test_service_not_configured(tmp_path: Path) -> None:
    settings = _settings(
        tmp_path,
        host_metrics_ssh_private_key_path="",
        ubuntu_ssh_host="",
        ubuntu_ssh_known_hosts_file="",
    )
    dto = get_host_metrics(make_client({}), settings)
    assert dto.enabled is True
    assert dto.configured is False
    assert dto.available is False
    assert dto.error_category == "not_configured"


def test_service_success_maps_dto(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    dto = get_host_metrics(make_client({}), settings)
    assert dto.available is True
    assert dto.error_category is None
    assert dto.cpu_percent == 6.1
    assert dto.memory_percent == 48.8
    assert dto.disk_percent == 54.5
    assert dto.network_interface == "enp0s3"


def test_service_connect_timeout_maps_category(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    state: dict[str, Any] = {"connect_error": socket.timeout("slow")}
    dto = get_host_metrics(make_client(state), settings)
    assert dto.available is False
    assert dto.error_category == "timeout"


def test_host_metrics_endpoint_requires_auth(client: TestClient) -> None:
    assert client.get("/api/system/host-metrics").status_code == 401
