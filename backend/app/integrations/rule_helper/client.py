"""SSH client for the restricted Ubuntu rule helper.

Same security posture as the firewall SSH client: host keys are verified
against the configured known_hosts file with a reject policy, credentials
come only from protected backend environment variables, and the only remote
command is the fixed helper constant — rule data travels as JSON on stdin.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, Callable

import paramiko

from app.integrations.rule_helper.exceptions import (
    RuleHelperError,
    RuleHelperErrorCategory,
)

HELPER_COMMAND = "sudo -n /usr/local/sbin/ir-rule-helper"

_ERROR_MAP = {
    "not_allowlisted": RuleHelperErrorCategory.VALIDATION_FAILED,
    "invalid_content": RuleHelperErrorCategory.VALIDATION_FAILED,
    "invalid_request": RuleHelperErrorCategory.VALIDATION_FAILED,
    "invalid_engine": RuleHelperErrorCategory.VALIDATION_FAILED,
    "duplicate_rule": RuleHelperErrorCategory.DUPLICATE_RULE,
    "not_found": RuleHelperErrorCategory.NOT_FOUND,
    "engine_validation_failed": RuleHelperErrorCategory.VALIDATION_FAILED,
    "reload_failed": RuleHelperErrorCategory.INSTALL_FAILED,
    "config_error": RuleHelperErrorCategory.INSTALL_FAILED,
    "too_large": RuleHelperErrorCategory.VALIDATION_FAILED,
    "invalid_json": RuleHelperErrorCategory.PROTOCOL_ERROR,
}


class RuleHelperClient:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        private_key_path: str | None,
        known_hosts_file: str,
        connect_timeout: float = 10.0,
        command_timeout: float = 60.0,
        password: str | None = None,
        client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._username = username
        self._private_key_path = private_key_path
        self._known_hosts_file = known_hosts_file
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout
        self._password = password
        self._client_factory = client_factory or paramiko.SSHClient
        self._client: Any | None = None

    def __enter__(self) -> "RuleHelperClient":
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
                password=self._password,
                key_filename=None if self._password else self._private_key_path,
                allow_agent=False,
                look_for_keys=False,
                timeout=self._connect_timeout,
                banner_timeout=self._connect_timeout,
                auth_timeout=self._connect_timeout,
            )
        except paramiko.BadHostKeyException:
            raise RuleHelperError(
                "SSH host key verification failed for the Ubuntu rule host.",
                category=RuleHelperErrorCategory.HOST_KEY_MISMATCH,
            ) from None
        except paramiko.AuthenticationException:
            raise RuleHelperError(
                "SSH authentication to the Ubuntu rule host failed.",
                category=RuleHelperErrorCategory.AUTHENTICATION_FAILED,
            ) from None
        except (socket.timeout, TimeoutError):
            raise RuleHelperError(
                "Timed out connecting to the Ubuntu rule host.",
                category=RuleHelperErrorCategory.TIMEOUT,
            ) from None
        except socket.gaierror:
            raise RuleHelperError(
                "Could not resolve the Ubuntu rule host.",
                category=RuleHelperErrorCategory.DNS_ERROR,
            ) from None
        except paramiko.SSHException:
            raise RuleHelperError(
                "SSH connection to the Ubuntu rule host failed.",
                category=RuleHelperErrorCategory.SSH_ERROR,
            ) from None
        except OSError:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            raise RuleHelperError(
                "Could not connect to the Ubuntu rule host.",
                category=RuleHelperErrorCategory.CONNECTION_REFUSED,
            ) from None
        self._client = client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001 - best-effort cleanup
                pass
            self._client = None

    def _call(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._client is None:
            raise RuleHelperError(
                "SSH connection has not been established.",
                category=RuleHelperErrorCategory.NOT_CONFIGURED,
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
        except (socket.timeout, TimeoutError):
            raise RuleHelperError(
                "Timed out waiting for the Ubuntu rule helper.",
                category=RuleHelperErrorCategory.TIMEOUT,
            ) from None
        except paramiko.SSHException:
            raise RuleHelperError(
                "Rule helper command execution failed.",
                category=RuleHelperErrorCategory.SSH_ERROR,
            ) from None
        try:
            decoded = json.loads(out_text) if out_text.strip() else {}
        except ValueError:
            raise RuleHelperError(
                "Rule helper returned an unreadable response.",
                category=RuleHelperErrorCategory.PROTOCOL_ERROR,
            ) from None
        if not isinstance(decoded, dict):
            raise RuleHelperError(
                "Rule helper returned an unreadable response.",
                category=RuleHelperErrorCategory.PROTOCOL_ERROR,
            )
        if exit_code != 0 or decoded.get("success") is not True:
            error_key = decoded.get("error") or "install_failed"
            message = decoded.get("message") or "The rule helper rejected the operation."
            raise RuleHelperError(
                str(message),
                category=_ERROR_MAP.get(str(error_key), RuleHelperErrorCategory.INSTALL_FAILED),
            )
        return decoded

    def status(self) -> dict[str, Any]:
        return self._call({"action": "status"})

    def list_rules(self, engine: str) -> list[dict[str, Any]]:
        result = self._call({"action": "list", "engine": engine})
        rules = result.get("rules")
        return rules if isinstance(rules, list) else []

    def install(self, *, engine: str, rule_id: str, content: str) -> dict[str, Any]:
        return self._call(
            {"action": "install", "engine": engine, "rule_id": rule_id, "content": content}
        )

    def rollback(
        self, *, engine: str, rule_id: str, previous_content: str | None
    ) -> dict[str, Any]:
        return self._call(
            {
                "action": "rollback",
                "engine": engine,
                "rule_id": rule_id,
                "previous_content": previous_content,
            }
        )

    def set_enabled(
        self, *, engine: str, rule_id: str, enabled: bool
    ) -> dict[str, Any]:
        return self._call(
            {
                "action": "set-enabled",
                "engine": engine,
                "rule_id": rule_id,
                "enabled": enabled,
            }
        )

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        client_factory: Callable[[], Any] | None = None,
    ) -> "RuleHelperClient":
        password = settings.ubuntu_ssh_password.get_secret_value() or None
        key_path = settings.ubuntu_ssh_private_key_path
        return cls(
            host=settings.ubuntu_ssh_host,
            port=settings.ubuntu_ssh_port,
            username=settings.ubuntu_ssh_username,
            private_key_path=str(Path(key_path)) if key_path else None,
            known_hosts_file=str(Path(settings.ubuntu_ssh_known_hosts_file)),
            connect_timeout=settings.ubuntu_ssh_connect_timeout,
            command_timeout=max(60.0, settings.ubuntu_ssh_command_timeout),
            password=password,
            client_factory=client_factory,
        )
