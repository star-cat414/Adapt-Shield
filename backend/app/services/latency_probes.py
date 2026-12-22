"""Response-time probe primitives (Phase 20).

Pure measurement/parse helpers with no DB or hub coupling, so they are
unit-testable with canned outputs. Probes use argv-array subprocess calls
(ping) and httpx's event hooks for real TTFB/DNS/connect/TLS splits.
"""

from __future__ import annotations

import platform
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any

import httpx

_PING_SUMMARY_PATTERNS = (
    # Windows: "Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),"
    re.compile(
        r"Sent\s*=\s*(\d+)[^\n]*?Received\s*=\s*(\d+)[^\n]*?Lost\s*=\s*\d+\s*\(\s*([\d.]+)\s*%\s*loss\s*\)",
        re.IGNORECASE,
    ),
    # Unix: "4 packets transmitted, 4 received, 0% packet loss"
    re.compile(
        r"(\d+)\s+packets?\s+transmitted[^\n]*?(\d+)\s+(?:packets?\s+)?received[^\n]*?"
        r"([\d.]+)\s*%\s*(?:packet\s*)?loss",
        re.IGNORECASE,
    ),
)
_WIN_RTT_RE = re.compile(
    r"Minimum\s*=\s*([\d.]+)\s*ms,\s*Maximum\s*=\s*([\d.]+)\s*ms,\s*Average\s*=\s*([\d.]+)\s*ms",
    re.IGNORECASE,
)
_UNIX_RTT_RE = re.compile(
    r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = ([\d.]+)/([\d.]+)/([\d.]+)/"
)


@dataclass(frozen=True)
class PingResult:
    sent: int
    received: int
    loss_pct: float
    min_ms: float | None
    avg_ms: float | None
    max_ms: float | None


@dataclass(frozen=True)
class HttpTiming:
    available: bool
    status_code: int | None
    total_ms: float
    ttfb_ms: float | None
    dns_ms: float | None
    connect_ms: float | None
    tls_ms: float | None
    error: str | None


def parse_ping_output(text: str) -> PingResult | None:
    summary = None
    for pattern in _PING_SUMMARY_PATTERNS:
        summary = pattern.search(text)
        if summary:
            break
    if not summary:
        return None
    sent, received, loss = int(summary.group(1)), int(summary.group(2)), float(summary.group(3))
    minimum = average = maximum = None
    win = _WIN_RTT_RE.search(text)
    unix = _UNIX_RTT_RE.search(text)
    if win:
        minimum, maximum, average = (float(win.group(1)), float(win.group(2)), float(win.group(3)))
    elif unix:
        minimum, average, maximum = (float(unix.group(1)), float(unix.group(2)), float(unix.group(3)))
    return PingResult(sent=sent, received=received, loss_pct=loss,
                      min_ms=minimum, avg_ms=average, max_ms=maximum)


def run_ping(host: str, count: int, *, timeout_per_reply: float = 2.0, overall_timeout: float = 20.0) -> PingResult | None:
    """Run the OS ping with an argv array (never a shell string)."""
    system = platform.system().lower()
    if system == "windows":
        args = ["ping", "-n", str(count), "-w", str(int(timeout_per_reply * 1000)), host]
    else:
        args = ["ping", "-c", str(count), "-W", str(max(1, int(timeout_per_reply))), host]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=overall_timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_ping_output(proc.stdout + proc.stderr)


_SHARED_HTTP_CLIENT: httpx.Client | None = None


def _http_client() -> httpx.Client:
    """Shared keep-alive client: per-probe totals must reflect the target
    service, not repeated TCP+TLS handshakes. DNS/connect/TLS splits are
    reported by httpx only on fresh connections; on reused connections
    they correctly read as ~0/None rather than invented values."""
    global _SHARED_HTTP_CLIENT
    if _SHARED_HTTP_CLIENT is None:
        _SHARED_HTTP_CLIENT = httpx.Client(
            timeout=5.0,
            follow_redirects=False,
            limits=httpx.Limits(max_keepalive_connections=4, max_connections=8),
        )
    return _SHARED_HTTP_CLIENT


def probe_http(url: str, *, timeout: float = 5.0) -> HttpTiming:
    """Real HTTP GET with connection-level timing split via httpx hooks."""
    marks: dict[str, float] = {}

    def stamp(name: str) -> None:
        marks.setdefault(name, time.perf_counter())

    extensions_seen: dict[str, Any] = {}
    started = time.perf_counter()
    try:
        client = _http_client()
        client.event_hooks = {
            "request": [lambda r: (stamp("start"), extensions_seen.update(request=r))],
            "response": [lambda r: stamp("ttfb")],
        }
        response = client.get(
            url, headers={"User-Agent": "AIR-LatencyMonitor/1.0"}, timeout=timeout
        )
        total_ms = round((time.perf_counter() - started) * 1000, 2)
        start = marks.get("start", started)
        ttfb_at = marks.get("ttfb")
        ttfb_ms = round((ttfb_at - start) * 1000, 2) if ttfb_at else None

        # DNS / TCP connect / TLS splits are exposed by httpx through the
        # httpcore trace extensions on the response request when present.
        dns_ms = connect_ms = tls_ms = None
        request = extensions_seen.get("request")
        trace = getattr(request, "extensions", {}).get("trace") if request else None
        if isinstance(trace, dict):
            def _ms(key: str) -> float | None:
                value = trace.get(key)
                return round(float(value) * 1000, 2) if isinstance(value, (int, float)) else None

            dns_ms = _ms("dns_lookup_time")
            connect_ms = _ms("connect_time")
            tls_ms = _ms("tls_handshake_time")

        # A completed HTTP exchange (any status) is an available probe;
        # transport errors are not. 5xx remains "available" with Warning.
        return HttpTiming(
            available=True,
            status_code=response.status_code,
            total_ms=total_ms,
            ttfb_ms=ttfb_ms,
            dns_ms=dns_ms,
            connect_ms=connect_ms,
            tls_ms=tls_ms,
            error=None,
        )
    except httpx.TimeoutException:
        return HttpTiming(False, None, round((time.perf_counter() - started) * 1000, 2), None, None, None, None, "timeout")
    except httpx.HTTPError as exc:
        return HttpTiming(
            False, None, round((time.perf_counter() - started) * 1000, 2),
            None, None, None, None, f"{type(exc).__name__}: {exc}"[:200],
        )
    except Exception as exc:  # noqa: BLE001 - probe must never raise
        return HttpTiming(
            False, None, round((time.perf_counter() - started) * 1000, 2),
            None, None, None, None, f"{type(exc).__name__}: {exc}"[:200],
        )


def probe_tcp(host: str, port: int, *, timeout: float = 2.0) -> tuple[bool, float | None, str | None]:
    import socket

    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.perf_counter() - started) * 1000, 2), None
    except OSError as exc:
        return False, None, f"{type(exc).__name__}: {exc}"[:200]
