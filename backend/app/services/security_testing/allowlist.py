"""Allow-list validation for Security Testing Center targets.

Single source of truth shared by the API layer and the Kali runner tests:
only lab hosts may ever be scanned. The default allowlist is the configured
school-portal host plus the lab /24; ``AI_SCAN_ALLOWED_TARGETS`` (comma
separated IPs/hostnames) replaces it wholesale when set.
"""

from __future__ import annotations

import ipaddress
import re

from app.core.config import Settings
from app.core.exceptions import BusinessRuleError

_HOSTNAME = re.compile(r"^[a-z0-9.\-]{1,253}$")


def allowed_ips(settings: Settings) -> set[str]:
    configured = (settings.ai_scan_allowed_targets or "").strip()
    if configured:
        return {part.strip() for part in configured.split(",") if part.strip()}
    ips = {settings.ubuntu_ssh_host.strip()} if settings.ubuntu_ssh_host else set()
    return {ip for ip in ips if ip}


def in_lab_network(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, settings: Settings) -> bool:
    if str(ip) in allowed_ips(settings):
        return True
    return ip in ipaddress.ip_network("192.168.137.0/24")


def validate_target(settings: Settings, value: str) -> str:
    candidate = (value or "").strip().lower()
    if not candidate or len(candidate) > 255 or not _HOSTNAME.match(candidate):
        raise BusinessRuleError("Target must be a valid IP address or hostname.")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        # Hostnames are only accepted when they name an allow-listed host.
        if candidate not in allowed_ips(settings) and candidate not in {"ubuntu", "kali"}:
            raise BusinessRuleError("Target hostname is not on the approved lab allowlist.")
        return candidate
    if not in_lab_network(ip, settings):
        raise BusinessRuleError("Target is outside the authorized lab network.")
    return str(ip)


def validate_url_target(settings: Settings, value: str) -> tuple[str, str]:
    """Validate an http(s) URL; returns (url, resolved_ip_or_host)."""
    candidate = (value or "").strip()
    if not candidate.lower().startswith(("http://", "https://")):
        raise BusinessRuleError("Target URL must start with http:// or https://.")
    host_part = candidate.split("://", 1)[1].split("/", 1)[0].split("@")[-1]
    host_only = host_part.split(":", 1)[0].strip().lower()
    if not _HOSTNAME.match(host_only):
        raise BusinessRuleError("Target URL host is invalid.")
    resolved = validate_target(settings, host_only)
    return candidate, resolved
