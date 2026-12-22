"""Internal structured results for the restricted UFW helper interface.

Verified helper contract (inspected on the Ubuntu host, 2026-12-09):
`/usr/local/sbin/ir-ufw-helper` reads one JSON object on stdin
(`{"action": "status"}` or `{"action": "block"|"unblock", "ip": "<ip>"}`),
writes a single JSON object on stdout
(`success`, `action`, `ip`, `message`, `error`, `dry_run`) and exits
0 (ok), 1 (validation), 2 (config), 3 (ufw error) or 99 (internal).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class HelperResult:
    success: bool
    action: str
    ip: str | None
    message: str
    error: str | None
    dry_run: bool
    exit_code: int


@dataclass(slots=True)
class UfwRule:
    number: int | None
    to_text: str
    action: str
    from_text: str
    comment: str | None
    raw: str
