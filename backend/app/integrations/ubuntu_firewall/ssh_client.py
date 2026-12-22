"""Restricted SSH client for the Ubuntu firewall helper.

Security invariants:
- authentication uses the configured private key or the password from
  protected backend environment variables (never hardcoded);
  `allow_agent=False` and `look_for_keys=False` always;
- host keys verified against the configured known_hosts file with a reject
  policy — there is intentionally no way to disable verification;
- the only remote command is the fixed constant below; caller data travels
  exclusively as JSON on stdin, never interpolated into a shell string.
"""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from typing import Any, Callable

import paramiko

from app.integrations.ubuntu_firewall.exceptions import (
    FirewallError,
    FirewallErrorCategory,
)

HELPER_COMMAND = "sudo -n /usr/local/sbin/ir-ufw-helper"

# Fixed read-only diagnostic used by the infrastructure health probe. It is a
# compile-time constant — callers can never inject command text.
HOSTNAME_COMMAND = "hostname"
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


class UbuntuSSHClient:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        private_key_path: str | None,
        known_hosts_file: str,
        connect_timeout: float = 10.0,
        command_timeout: float = 15.0,
        password: str | None = None,
        client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._username = username
        self._private_key_path = private_key_path
        self._password = password
        self._known_hosts_file = known_hosts_file
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout
        self._client_factory = client_factory or paramiko.SSHClient
        self._client: Any | None = None

    def __enter__(self) -> "UbuntuSSHClient":
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def connect(self) -> None:
        client = self._client_factory()
        try:
            client.load_host_keys(self._known_hosts_file)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            connect_kwargs: dict[str, Any] = {
                "hostname": self._host,
                "port": self._port,
                "username": self._username,
                "password": self._password,
                "key_filename": None if self._password else self._private_key_path,
                "allow_agent": False,
                "look_for_keys": False,
                "timeout": self._connect_timeout,
                "banner_timeout": self._connect_timeout,
                "auth_timeout": self._connect_timeout,
            }
            client.connect(**connect_kwargs)
        except paramiko.BadHostKeyException:
            raise FirewallError(
                "SSH host key verification failed for the Ubuntu firewall host.",
                category=FirewallErrorCategory.HOST_KEY_MISMATCH,
            ) from None
        except paramiko.AuthenticationException:
            raise FirewallError(
                "SSH authentication to the Ubuntu firewall host failed.",
                category=FirewallErrorCategory.AUTHENTICATION_FAILED,
            ) from None
        except (socket.timeout, TimeoutError):
            raise FirewallError(
                "Timed out connecting to the Ubuntu firewall host.",
                category=FirewallErrorCategory.TIMEOUT,
            ) from None
        except socket.gaierror:
            raise FirewallError(
                "Could not resolve the Ubuntu firewall host.",
                category=FirewallErrorCategory.DNS_ERROR,
            ) from None
        except paramiko.SSHException:
            raise FirewallError(
                "SSH connection to the Ubuntu firewall host failed.",
                category=FirewallErrorCategory.SSH_ERROR,
            ) from None
        except OSError:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            raise FirewallError(
                "Could not connect to the Ubuntu firewall host.",
                category=FirewallErrorCategory.CONNECTION_REFUSED,
            ) from None
        self._client = client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            self._client = None

    def run_helper(self, payload: dict[str, Any]) -> tuple[int, str, str]:
        """Run the fixed restricted-helper command with JSON on stdin."""

        if self._client is None:
            raise FirewallError(
                "SSH connection has not been established.",
                category=FirewallErrorCategory.NOT_CONFIGURED,
            )
        try:
            stdin, stdout, stderr = self._client.exec_command(
                HELPER_COMMAND, timeout=self._command_timeout
            )
            stdin.write(json.dumps(payload))
            stdin.flush()
            if hasattr(stdin, "channel"):
                try:
                    stdin.channel.shutdown_write()
                except Exception:  # noqa: BLE001 - fake/real channel parity
                    pass
            exit_code = stdout.channel.recv_exit_status()
            out_text = stdout.read().decode("utf-8", errors="replace")
            err_text = stderr.read().decode("utf-8", errors="replace")
        except (socket.timeout, TimeoutError):
            raise FirewallError(
                "Timed out waiting for the Ubuntu firewall helper.",
                category=FirewallErrorCategory.TIMEOUT,
            ) from None
        except paramiko.SSHException:
            raise FirewallError(
                "SSH command execution on the Ubuntu firewall host failed.",
                category=FirewallErrorCategory.SSH_ERROR,
            ) from None
        return int(exit_code), out_text, err_text

    def run_hostname(self) -> str:
        """Run the fixed ``hostname`` diagnostic on an established connection.

        Proves SSH handshake + host-key verification + authentication without
        executing anything caller-controlled. Returns the validated hostname.
        """
        if self._client is None:
            raise FirewallError(
                "SSH connection has not been established.",
                category=FirewallErrorCategory.NOT_CONFIGURED,
            )
        try:
            _stdin, stdout, _stderr = self._client.exec_command(
                HOSTNAME_COMMAND, timeout=self._command_timeout
            )
            exit_code = stdout.channel.recv_exit_status()
            text = stdout.read().decode("utf-8", errors="replace").strip()
        except (socket.timeout, TimeoutError):
            raise FirewallError(
                "Timed out running the SSH hostname diagnostic.",
                category=FirewallErrorCategory.TIMEOUT,
            ) from None
        except paramiko.SSHException:
            raise FirewallError(
                "SSH hostname diagnostic failed.",
                category=FirewallErrorCategory.SSH_ERROR,
            ) from None
        hostname = text.splitlines()[0].strip() if text else ""
        if exit_code != 0 or not _HOSTNAME_RE.match(hostname):
            raise FirewallError(
                "SSH hostname diagnostic returned an unexpected response.",
                category=FirewallErrorCategory.SSH_ERROR,
            )
        return hostname

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        client_factory: Callable[[], Any] | None = None,
    ) -> "UbuntuSSHClient":
        password = settings.ubuntu_ssh_password.get_secret_value() or None
        key_path = settings.ubuntu_ssh_private_key_path
        return cls(
            host=settings.ubuntu_ssh_host,
            port=settings.ubuntu_ssh_port,
            username=settings.ubuntu_ssh_username,
            private_key_path=str(Path(key_path)) if key_path else None,
            known_hosts_file=str(Path(settings.ubuntu_ssh_known_hosts_file)),
            connect_timeout=settings.ubuntu_ssh_connect_timeout,
            command_timeout=settings.ubuntu_ssh_command_timeout,
            password=password,
            client_factory=client_factory,
        )
