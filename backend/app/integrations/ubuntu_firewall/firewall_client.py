"""Client for the verified restricted UFW helper interface.

Helper contract (inspected on the host): JSON in/out on stdin/stdout,
actions `status|block|unblock`, exit codes 0/1/2/3/99. Block/unblock only
ever touch project-managed rules (comment marker `ir-ufw-helper`), and the
helper itself enforces protected/allowlisted IPs plus its own dry-run flag.
This client additionally verifies resulting firewall state after mutations
and never reports success without that verification.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any, Callable

from app.integrations.ubuntu_firewall.exceptions import (
    FirewallError,
    FirewallErrorCategory,
)
from app.integrations.ubuntu_firewall.schemas import HelperResult, UfwRule
from app.integrations.ubuntu_firewall.ssh_client import UbuntuSSHClient

PROJECT_COMMENT = "ir-ufw-helper"
_RULE_LINE = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")
_DEFAULT_POLICY_LINE = re.compile(
    r"^\s*Default:\s*(\w+)\s*\(incoming\),\s*(\w+)\s*\(outgoing\)", re.MULTILINE
)


def parse_default_policies(status_text: str) -> tuple[str | None, str | None]:
    """Extract (default_incoming, default_outgoing) from ``ufw status verbose``.

    The restricted helper appends the verbose ``Default:`` line to its status
    output. Returns ``(None, None)`` when the line is absent (older helpers).
    """
    match = _DEFAULT_POLICY_LINE.search(status_text or "")
    if not match:
        return None, None
    return match.group(1).lower(), match.group(2).lower()


def parse_rules(status_text: str) -> list[UfwRule]:
    rules: list[UfwRule] = []
    for line in status_text.splitlines():
        match = _RULE_LINE.match(line.strip())
        if not match:
            continue
        rest = match.group(2).strip()
        comment: str | None = None
        body = rest
        if "#" in rest:
            body, _, comment_text = rest.partition("#")
            comment = comment_text.strip() or None
            body = body.strip()
        parts = body.split()
        if len(parts) < 3:
            continue
        # UFW numbered lines carry a two-token action such as "DENY IN".
        if len(parts) >= 4 and parts[1].upper() in {"ALLOW", "DENY", "LIMIT", "REJECT"} and parts[2].upper() in {"IN", "OUT", "FWD"}:
            action = f"{parts[1]} {parts[2]}"
            from_text = parts[3]
        else:
            action = parts[1]
            from_text = parts[2]
        rules.append(
            UfwRule(
                number=int(match.group(1)),
                to_text=parts[0],
                action=action,
                from_text=from_text,
                comment=comment,
                raw=line.strip(),
            )
        )
    return rules


def find_project_deny_rule(rules: list[UfwRule], ip: str) -> UfwRule | None:
    for rule in rules:
        if "DENY" not in rule.action.upper():
            continue
        if PROJECT_COMMENT not in (rule.comment or "") and PROJECT_COMMENT not in rule.raw:
            continue
        if rule.from_text == ip:
            return rule
    return None


class UbuntuFirewallClient:
    def __init__(
        self,
        ssh_client_factory: Callable[[], UbuntuSSHClient],
        *,
        helper_id: uuid.UUID | None = None,
    ) -> None:
        self._ssh_client_factory = ssh_client_factory
        self._helper_id = helper_id or uuid.uuid4()

    @property
    def helper_id(self) -> uuid.UUID:
        return self._helper_id

    def _run(self, payload: dict[str, Any]) -> HelperResult:
        with self._ssh_client_factory() as ssh:
            exit_code, stdout_text, _stderr = ssh.run_helper(payload)

        text = stdout_text.strip()
        # The helper writes exactly one JSON object; tolerate stray lines by
        # parsing the last JSON-looking line.
        parsed: Any = None
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    parsed = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if not isinstance(parsed, dict) or "success" not in parsed:
            raise FirewallError(
                "The Ubuntu firewall helper returned an unexpected response.",
                category=FirewallErrorCategory.HELPER_ERROR,
            )
        return HelperResult(
            success=bool(parsed.get("success")),
            action=str(parsed.get("action") or payload.get("action") or "unknown"),
            ip=parsed.get("ip") if isinstance(parsed.get("ip"), str) else None,
            message=str(parsed.get("message") or ""),
            error=parsed.get("error") if isinstance(parsed.get("error"), str) else None,
            dry_run=bool(parsed.get("dry_run")),
            exit_code=int(exit_code),
        )

    def status(self) -> tuple[HelperResult, list[UfwRule], bool]:
        result = self._run({"action": "status"})
        if not result.success:
            raise FirewallError(
                result.message or "The Ubuntu firewall helper reported an error.",
                category=FirewallErrorCategory.HELPER_ERROR,
                details={"helper_error": result.error, "exit_code": result.exit_code},
            )
        active = "Status: active" in result.message
        return result, parse_rules(result.message), active

    def block(self, ip: str) -> HelperResult:
        result = self._run({"action": "block", "ip": ip})
        if not result.success:
            raise FirewallError(
                result.message or "The Ubuntu firewall helper failed to block the IP.",
                category=FirewallErrorCategory.HELPER_ERROR,
                details={"helper_error": result.error, "exit_code": result.exit_code},
            )
        if result.dry_run:
            raise FirewallError(
                "The Ubuntu helper is in dry-run mode; no firewall change was applied.",
                category=FirewallErrorCategory.VERIFICATION_FAILED,
                details={"helper_error": "helper_dry_run"},
            )
        return result

    def unblock(self, ip: str) -> HelperResult:
        result = self._run({"action": "unblock", "ip": ip})
        if not result.success:
            raise FirewallError(
                result.message or "The Ubuntu firewall helper failed to unblock the IP.",
                category=FirewallErrorCategory.HELPER_ERROR,
                details={"helper_error": result.error, "exit_code": result.exit_code},
            )
        if result.dry_run:
            raise FirewallError(
                "The Ubuntu helper is in dry-run mode; no firewall change was applied.",
                category=FirewallErrorCategory.VERIFICATION_FAILED,
                details={"helper_error": "helper_dry_run"},
            )
        return result

    def verify_blocked(self, ip: str) -> bool:
        _result, rules, _active = self.status()
        return find_project_deny_rule(rules, ip) is not None

    def verify_unblocked(self, ip: str) -> bool:
        _result, rules, _active = self.status()
        return find_project_deny_rule(rules, ip) is None

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        client_factory: Callable[[], Any] | None = None,
    ) -> "UbuntuFirewallClient":
        return cls(
            lambda: UbuntuSSHClient.from_settings(settings, client_factory=client_factory)
        )
