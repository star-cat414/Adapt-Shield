"""Restricted read-only Ubuntu host-metrics client.

Mirrors the firewall SSH client’s security model: private-key auth only,
host keys always verified against the pinned known_hosts (RejectPolicy),
and the only remote command is the fixed helper path. The `ir-metrics`
user’s authorized_keys entry additionally forces this exact command
server-side, so even a stolen metrics key can only read host metrics.
"""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass
from typing import Any, Callable

import paramiko

from app.integrations.host_metrics.exceptions import (
    HostMetricsError,
    HostMetricsErrorCategory,
)

METRICS_COMMAND = "/usr/local/sbin/ir-host-metrics"


@dataclass(frozen=True)
class HostMetricsData:
    hostname: str | None
    cpu_percent: float | None
    memory_percent: float | None
    memory_total_bytes: int | None
    memory_used_bytes: int | None
    disk_percent: float | None
    disk_total_bytes: int | None
    disk_used_bytes: int | None
    uptime_seconds: float | None
    network_interface: str | None
    network_rx_bytes: int | None
    network_tx_bytes: int | None
    network_speed_mbps: int | None


def _as_float(value: Any) -> float | None:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _as_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class NetworkSnapshot:
    sampled_at: str | None
    interfaces: list[dict[str, Any]]
    connections: list[dict[str, Any]]


def _as_str(value: Any, limit: int = 64) -> str | None:
    return str(value)[:limit] if isinstance(value, str) and value else None


def parse_network_snapshot(payload: Any) -> NetworkSnapshot:
    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise HostMetricsError(
            "The Ubuntu host-metrics helper reported an error.",
            category=HostMetricsErrorCategory.HELPER_ERROR,
        )
    interfaces: list[dict[str, Any]] = []
    raw_interfaces = payload.get("interfaces")
    if isinstance(raw_interfaces, list):
        for item in raw_interfaces[:32]:
            if not isinstance(item, dict):
                continue
            interfaces.append({
                "name": _as_str(item.get("name"), 32),
                "mac": _as_str(item.get("mac"), 32),
                "mtu": _as_int(item.get("mtu")),
                "operstate": _as_str(item.get("operstate"), 16),
                "speed_mbps": _as_int(item.get("speed_mbps")),
                "ipv4": _as_str(item.get("ipv4"), 64),
                "rx_bytes": _as_int(item.get("rx_bytes")),
                "rx_packets": _as_int(item.get("rx_packets")),
                "rx_errors": _as_int(item.get("rx_errors")),
                "rx_dropped": _as_int(item.get("rx_dropped")),
                "tx_bytes": _as_int(item.get("tx_bytes")),
                "tx_packets": _as_int(item.get("tx_packets")),
                "tx_errors": _as_int(item.get("tx_errors")),
                "tx_dropped": _as_int(item.get("tx_dropped")),
            })
    connections: list[dict[str, Any]] = []
    raw_connections = payload.get("connections")
    if isinstance(raw_connections, list):
        for item in raw_connections[:300]:
            if not isinstance(item, dict):
                continue
            connections.append({
                "protocol": _as_str(item.get("protocol"), 8),
                "local_ip": _as_str(item.get("local_ip"), 64),
                "local_port": _as_int(item.get("local_port")),
                "remote_ip": _as_str(item.get("remote_ip"), 64),
                "remote_port": _as_int(item.get("remote_port")),
                "state": _as_str(item.get("state"), 24),
                "process": _as_str(item.get("process"), 64),
            })
    return NetworkSnapshot(
        sampled_at=_as_str(payload.get("timestamp"), 40),
        interfaces=interfaces,
        connections=connections,
    )


def parse_metrics(payload: Any) -> HostMetricsData:
    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise HostMetricsError(
            "The Ubuntu host-metrics helper reported an error.",
            category=HostMetricsErrorCategory.HELPER_ERROR,
        )
    memory = payload.get("memory") if isinstance(payload.get("memory"), dict) else {}
    disk = payload.get("disk") if isinstance(payload.get("disk"), dict) else {}
    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    hostname = payload.get("hostname")
    iface = network.get("interface")
    return HostMetricsData(
        hostname=str(hostname)[:128] if isinstance(hostname, str) and hostname else None,
        cpu_percent=_as_float(payload.get("cpu_percent")),
        memory_percent=_as_float(memory.get("percent")),
        memory_total_bytes=_as_int(memory.get("total_bytes")),
        memory_used_bytes=_as_int(memory.get("used_bytes")),
        disk_percent=_as_float(disk.get("percent")),
        disk_total_bytes=_as_int(disk.get("total_bytes")),
        disk_used_bytes=_as_int(disk.get("used_bytes")),
        uptime_seconds=_as_float(payload.get("uptime_seconds")),
        network_interface=str(iface)[:64] if isinstance(iface, str) and iface else None,
        network_rx_bytes=_as_int(network.get("rx_bytes")),
        network_tx_bytes=_as_int(network.get("tx_bytes")),
        network_speed_mbps=_as_int(network.get("speed_mbps")),
    )


class HostMetricsClient:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        private_key_path: str,
        known_hosts_file: str,
        connect_timeout: float = 10.0,
        command_timeout: float = 15.0,
        client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._username = username
        self._private_key_path = private_key_path
        self._known_hosts_file = known_hosts_file
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout
        self._client_factory = client_factory or paramiko.SSHClient
        self._client: Any | None = None

    def __enter__(self) -> "HostMetricsClient":
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def connect(self) -> None:
        client = self._client_factory()
        try:
            client.load_host_keys(self._known_hosts_file)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(
                hostname=self._host,
                port=self._port,
                username=self._username,
                key_filename=self._private_key_path,
                allow_agent=False,
                look_for_keys=False,
                timeout=self._connect_timeout,
                banner_timeout=self._connect_timeout,
                auth_timeout=self._connect_timeout,
            )
        except paramiko.BadHostKeyException:
            raise HostMetricsError(
                "SSH host key verification failed for the Ubuntu host.",
                category=HostMetricsErrorCategory.HOST_KEY_MISMATCH,
            ) from None
        except paramiko.AuthenticationException:
            raise HostMetricsError(
                "SSH authentication to the Ubuntu host failed.",
                category=HostMetricsErrorCategory.AUTHENTICATION_FAILED,
            ) from None
        except (socket.timeout, TimeoutError):
            raise HostMetricsError(
                "Timed out connecting to the Ubuntu host.",
                category=HostMetricsErrorCategory.TIMEOUT,
            ) from None
        except socket.gaierror:
            raise HostMetricsError(
                "Could not resolve the Ubuntu host.",
                category=HostMetricsErrorCategory.DNS_ERROR,
            ) from None
        except paramiko.SSHException:
            raise HostMetricsError(
                "SSH connection to the Ubuntu host failed.",
                category=HostMetricsErrorCategory.SSH_ERROR,
            ) from None
        except OSError:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            raise HostMetricsError(
                "Could not connect to the Ubuntu host.",
                category=HostMetricsErrorCategory.CONNECTION_REFUSED,
            ) from None
        self._client = client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            self._client = None

    def _fetch_payload(self) -> dict[str, Any]:
        if self._client is None:
            raise HostMetricsError(
                "SSH connection has not been established.",
                category=HostMetricsErrorCategory.NOT_CONFIGURED,
            )
        try:
            _stdin, stdout, _stderr = self._client.exec_command(
                METRICS_COMMAND, timeout=self._command_timeout
            )
            exit_code = stdout.channel.recv_exit_status()
            out_text = stdout.read().decode("utf-8", errors="replace")
        except (socket.timeout, TimeoutError):
            raise HostMetricsError(
                "Timed out waiting for the Ubuntu host-metrics helper.",
                category=HostMetricsErrorCategory.TIMEOUT,
            ) from None
        except paramiko.SSHException:
            raise HostMetricsError(
                "SSH command execution on the Ubuntu host failed.",
                category=HostMetricsErrorCategory.SSH_ERROR,
            ) from None

        payload: Any = None
        for line in reversed(out_text.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    payload = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if not isinstance(payload, dict) or "success" not in payload:
            raise HostMetricsError(
                "The Ubuntu host-metrics helper returned an unexpected response.",
                category=HostMetricsErrorCategory.INVALID_RESPONSE,
            )
        if exit_code != 0 and payload.get("success") is not True:
            raise HostMetricsError(
                "The Ubuntu host-metrics helper reported an error.",
                category=HostMetricsErrorCategory.HELPER_ERROR,
            )
        return payload

    def get_metrics(self) -> HostMetricsData:
        return parse_metrics(self._fetch_payload())

    def get_network_snapshot(self) -> NetworkSnapshot:
        return parse_network_snapshot(self._fetch_payload())

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        client_factory: Callable[[], Any] | None = None,
    ) -> "HostMetricsClient":
        # Host, port, known-hosts and timeouts intentionally reuse the
        # Ubuntu SSH settings; only the metrics user + key are distinct.
        return cls(
            host=settings.ubuntu_ssh_host,
            port=settings.ubuntu_ssh_port,
            username=settings.host_metrics_ssh_username,
            private_key_path=str(settings.host_metrics_ssh_private_key_path),
            known_hosts_file=str(settings.ubuntu_ssh_known_hosts_file),
            connect_timeout=settings.ubuntu_ssh_connect_timeout,
            command_timeout=settings.ubuntu_ssh_command_timeout,
            client_factory=client_factory,
        )
