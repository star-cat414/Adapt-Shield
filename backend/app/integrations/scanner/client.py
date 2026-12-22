"""SSH client for the Kali forced-command scan runner.

Security posture mirrors the other restricted clients: host keys verified
against the pinned known_hosts (RejectPolicy), key-only auth from a
dedicated backend key, agent forwarding and stored-key lookup disabled,
and the only remote command is the runner's forced command — the job
spec travels as one JSON object on stdin.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, Callable

import paramiko

from app.core.exceptions import BusinessRuleError


class ScanRunnerError(BusinessRuleError):
    def __init__(self, message: str, *, category: str = "runner_error") -> None:
        super().__init__(message)
        self.message = message
        self.category = category


class KaliScanRunner:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        private_key_path: str,
        known_hosts_file: str,
        connect_timeout: float = 10.0,
        command_timeout: float = 60.0,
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
        self._channel: Any | None = None

    def __enter__(self) -> "KaliScanRunner":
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
            raise ScanRunnerError(
                "SSH host key verification failed for the Kali scan runner.",
                category="host_key_mismatch",
            ) from None
        except paramiko.AuthenticationException:
            raise ScanRunnerError(
                "SSH authentication to the Kali scan runner failed.",
                category="authentication_failed",
            ) from None
        except (socket.timeout, TimeoutError):
            raise ScanRunnerError(
                "Timed out connecting to the Kali scan runner.",
                category="timeout",
            ) from None
        except (socket.gaierror, OSError):
            raise ScanRunnerError(
                "Kali scan runner is unreachable.",
                category="connection_refused",
            ) from None
        except paramiko.SSHException:
            raise ScanRunnerError(
                "SSH connection to the Kali scan runner failed.",
                category="ssh_error",
            ) from None
        self._client = client

    def close(self) -> None:
        for obj in (self._channel, self._client):
            if obj is not None:
                try:
                    obj.close()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    pass
        self._channel = None
        self._client = None

    def run(self, payload: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        """Send one job spec to the forced-command runner; return its JSON."""
        if self._client is None:
            raise ScanRunnerError(
                "SSH connection has not been established.",
                category="not_configured",
            )
        try:
            _stdin, stdout, _stderr = self._client.exec_command(
                "", timeout=timeout or self._command_timeout
            )
            channel = stdout.channel
            channel.settimeout(timeout or self._command_timeout)
            stdin = stdout.channel.makefile_stdin("w") if hasattr(stdout.channel, "makefile_stdin") else None
            if stdin is not None:
                stdin.write(json.dumps(payload) + "\n")
                stdin.flush()
                stdin.close()
            else:  # pragma: no cover - fake clients
                stdout.channel.sendall((json.dumps(payload) + "\n").encode())
                stdout.channel.shutdown_write()
            exit_code = channel.recv_exit_status()
            out_text = stdout.read().decode("utf-8", errors="replace")
        except (socket.timeout, TimeoutError):
            raise ScanRunnerError(
                "The scan job exceeded its time limit.",
                category="timeout",
            ) from None
        except paramiko.SSHException:
            raise ScanRunnerError(
                "Scan runner command execution failed.",
                category="ssh_error",
            ) from None

        decoded: Any = None
        for line in reversed(out_text.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    decoded = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if not isinstance(decoded, dict) or "success" not in decoded:
            raise ScanRunnerError(
                "The scan runner returned an unreadable response.",
                category="protocol_error",
            )
        if decoded.get("success") is not True:
            raise ScanRunnerError(
                str(decoded.get("message") or "The scan runner rejected the job."),
                category="runner_rejected",
            )
        return decoded

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        client_factory: Callable[[], Any] | None = None,
    ) -> "KaliScanRunner":
        return cls(
            host=settings.kali_host,
            port=22,
            username=settings.kali_ssh_username,
            private_key_path=str(Path(settings.kali_ssh_private_key_path)),
            known_hosts_file=str(Path(settings.kali_ssh_known_hosts_file)),
            connect_timeout=settings.ubuntu_ssh_connect_timeout,
            command_timeout=60.0,
            client_factory=client_factory,
        )
