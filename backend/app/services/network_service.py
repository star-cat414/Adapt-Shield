"""Live network telemetry service (Phase 18).

One managed collection path: the restricted host-metrics helper provides
interface counters + connection snapshots over key-verified SSH; this
service turns consecutive counter samples into real rates (never from a
single cumulative reading), caches briefly so many tabs do not stampede
the helper, and degrades honestly to stale/unknown when collection fails.
Host/port probes are passive TCP connects from the control plane with
short timeouts — no scanning, no credentials involved.
"""

from __future__ import annotations

import logging
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.integrations.host_metrics.client import HostMetricsClient
from app.integrations.host_metrics.exceptions import HostMetricsError
from app.integrations.wazuh.normalization import severity_for_level
from app.models.alert import Alert

logger = logging.getLogger("air.network.service")

_CACHE_TTL_SECONDS = 2.0
_PORTS_TTL_SECONDS = 10.0
_LOCK = threading.Lock()
_cache: dict[str, Any] = {
    "at": 0.0,
    "payload": None,
    "last_good": None,
    "last_error": None,
    "last_success_at": None,
    "samples": {},  # iface -> (mono_ts, {counter: value})
}
_ports_cache: dict[str, Any] = {"at": 0.0, "ports": []}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _rates(interfaces: list[dict[str, Any]], now_mono: float) -> list[dict[str, Any]]:
    previous: dict[str, tuple[float, dict[str, Any]]] = _cache["samples"]
    enriched: list[dict[str, Any]] = []
    new_samples: dict[str, tuple[float, dict[str, Any]]] = {}
    counter_keys = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")
    for iface in interfaces:
        entry = dict(iface)
        name = entry.get("name")
        counters = {key: entry.get(key) for key in counter_keys}
        if isinstance(name, str):
            new_samples[name] = (now_mono, counters)
        rx_mbps = tx_mbps = rx_pps = tx_pps = utilization = None
        known = previous.get(name) if isinstance(name, str) else None
        if known:
            prev_ts, prev_counters = known
            dt = now_mono - prev_ts
            if dt > 0:
                def delta(key: str, bits: bool = False) -> float | None:
                    cur, old = entry.get(key), prev_counters.get(key)
                    if not isinstance(cur, int) or not isinstance(old, int) or cur < old:
                        return None  # counter reset / missing sample
                    value = (cur - old) / dt
                    return round(value * 8 / 1_000_000, 3) if bits else round(value, 1)

                rx_mbps = delta("rx_bytes", bits=True)
                tx_mbps = delta("tx_bytes", bits=True)
                rx_pps = delta("rx_packets")
                tx_pps = delta("tx_packets")
                speed = entry.get("speed_mbps")
                if speed and rx_mbps is not None and tx_mbps is not None:
                    utilization = round(max(rx_mbps, tx_mbps) / float(speed) * 100, 1)
        entry.update({
            "rx_mbps": rx_mbps, "tx_mbps": tx_mbps,
            "rx_pps": rx_pps, "tx_pps": tx_pps,
            "utilization_pct": utilization,
        })
        enriched.append(entry)
    _cache["samples"] = new_samples
    return enriched


def _tcp_probe(host: str, port: int, timeout: float = 1.2) -> tuple[bool, float | None]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.monotonic() - started) * 1000, 1)
    except OSError:
        return False, None


def _http_status(host: str, port: int, timeout: float = 1.2) -> int | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(128)
        parts = data.split(b" ", 2)
        return int(parts[1]) if len(parts) > 1 else None
    except (OSError, ValueError):
        return None


_PORT_SPECS: list[tuple[str, int, str, bool]] = [
    ("SSH", 22, "ubuntu", False),
    ("HTTP (demo portal)", 80, "ubuntu", True),
    ("HTTPS", 443, "ubuntu", True),
    ("Wazuh Manager API", 55000, "tunnel", True),
    ("Wazuh Indexer", 9200, "tunnel", True),
    ("FastAPI backend", 8000, "local", True),
    ("Next.js frontend", 3000, "local", True),
    ("PostgreSQL", 5432, "local", False),
]


def _check_ports(settings: Settings) -> list[dict[str, Any]]:
    now_iso = datetime.now(UTC).isoformat()
    ubuntu = (settings.ubuntu_ssh_host or "").strip()
    out: list[dict[str, Any]] = []
    for name, port, where, http in _PORT_SPECS:
        host = ubuntu if where == "ubuntu" else "127.0.0.1"
        source = "SSH tunnel" if where == "tunnel" else ("Control plane" if where == "local" else "LAN direct")
        if not host:
            out.append({"name": name, "port": port, "protocol": "TCP", "host": host,
                        "source": source, "status": "Unknown", "response_ms": None,
                        "http_status": None, "checked_at": now_iso,
                        "detail": "Target host not configured"})
            continue
        ok, ms = _tcp_probe(host, port, timeout=1.0)
        http_status = _http_status(host, port, timeout=1.0) if ok and http else None
        if not ok:
            status, detail = "Offline", "No TCP response"
        elif http_status in (401, 403):
            status, detail = "Online (auth required)", f"HTTP {http_status} — reachable, authentication required"
        elif http_status is not None and http_status >= 500:
            status, detail = "Warning", f"HTTP {http_status} from service"
        elif http_status is not None:
            status, detail = "Online", f"HTTP {http_status}"
        else:
            status, detail = "Online", "TCP reachable"
        out.append({"name": name, "port": port, "protocol": "TCP", "host": host,
                    "source": source, "status": status, "response_ms": ms,
                    "http_status": http_status, "checked_at": now_iso, "detail": detail})
    return out


def _cached_ports(settings: Settings) -> list[dict[str, Any]]:
    now = time.monotonic()
    if _ports_cache["ports"] and now - _ports_cache["at"] < _PORTS_TTL_SECONDS:
        return list(_ports_cache["ports"])
    ports = _check_ports(settings)
    _ports_cache["at"] = now
    _ports_cache["ports"] = ports
    return list(ports)


def _resolve_kali_ip(settings: Settings) -> str | None:
    configured = (settings.kali_host or "").strip()
    if configured:
        return configured
    mac = (settings.kali_mac or "").strip().lower().replace(":", "-").replace(".", "-")
    if not mac:
        return None
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        for line in proc.stdout.splitlines():
            if mac in line.lower():
                parts = line.split()
                if parts:
                    return parts[0]
    except Exception:  # noqa: BLE001 - ARP lookup is best-effort only
        logger.debug("Kali ARP lookup failed.", exc_info=True)
    return None


def _hosts(settings: Settings, collector_ok: bool) -> list[dict[str, Any]]:
    ubuntu_ip = (settings.ubuntu_ssh_host or "").strip() or None
    windows_ip = "127.0.0.1"
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidate = str(info[4][0])
            if candidate.startswith("169.254.") or candidate.startswith("127."):
                continue
            windows_ip = candidate
            break
    except OSError:
        pass
    kali_ip = _resolve_kali_ip(settings)

    def probe(ip: str | None) -> tuple[str, float | None]:
        if not ip:
            return "Unknown", None
        ok, ms = _tcp_probe(ip, 22, timeout=1.5)
        return ("Reachable" if ok else "Unreachable"), ms

    if collector_ok:
        ubuntu_status, ubuntu_ms = "Reachable", None
    else:
        ubuntu_status, ubuntu_ms = probe(ubuntu_ip)
    kali_status, kali_ms = probe(kali_ip)
    _, windows_ms = _tcp_probe("127.0.0.1", 8000, timeout=1.0)
    return [
        {"key": "ubuntu", "name": "Ubuntu Security Server", "ip": ubuntu_ip,
         "os": "Ubuntu Server", "status": ubuntu_status, "response_ms": ubuntu_ms,
         "detail": "Wazuh · Suricata · Nginx · UFW · SSH tunnel target"},
        {"key": "windows", "name": "Windows Control Plane", "ip": windows_ip,
         "os": "Windows 11", "status": "Reachable", "response_ms": windows_ms,
         "detail": "FastAPI + Next.js + PostgreSQL (this host)"},
        {"key": "kali", "name": "Kali Testing Machine", "ip": kali_ip,
         "os": "Kali Linux", "status": kali_status, "response_ms": kali_ms,
         "detail": "Authorized attack simulation only (SSH probe; ICMP not used)"},
    ]


def _last_event_times(session: Session) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for key, source_type in (("suricata", "suricata"), ("wazuh", "wazuh"), ("nginx", "nginx")):
        value = session.scalar(
            select(func.max(Alert.alert_timestamp)).where(Alert.source_type == source_type)
        )
        out[key] = _iso(value)
    return out


def get_live_snapshot(
    session: Session,
    settings: Settings | None = None,
    *,
    snapshot_client: Any | None = None,
) -> dict[str, Any]:
    settings = settings or get_settings()
    now_mono = time.monotonic()
    with _LOCK:
        if _cache["payload"] is not None and now_mono - _cache["at"] < _CACHE_TTL_SECONDS:
            return _cache["payload"]

    collector: dict[str, Any]
    interfaces: list[dict[str, Any]] = []
    connections: list[dict[str, Any]] = []
    sampled_at: str | None = None
    stale = False
    client = snapshot_client
    owned = False
    try:
        if client is None:
            client = HostMetricsClient.from_settings(settings)
            client.connect()
            owned = True
        snapshot = client.get_network_snapshot()
        sampled_at = snapshot.sampled_at
        interfaces = _rates(snapshot.interfaces, now_mono)
        connections = snapshot.connections
        collector = {"status": "ok", "error_category": None,
                     "detail": "Interface counters collected via restricted helper."}
        with _LOCK:
            _cache["last_error"] = None
            _cache["last_success_at"] = datetime.now(UTC)
    except HostMetricsError as exc:
        collector = {"status": "error", "error_category": exc.category.value,
                     "detail": exc.message}
        with _LOCK:
            _cache["last_error"] = collector
        if _cache["last_good"] is not None:
            stale = True
            payload = dict(_cache["last_good"])
            payload["stale"] = True
            payload["collector"] = collector
            payload["age_seconds"] = round(now_mono - _cache["at"], 1)
            return payload
    finally:
        if owned and client is not None:
            client.close()

    hosts = _hosts(settings, collector_ok=collector["status"] == "ok")
    last_events = _last_event_times(session)
    db_ok = True
    try:
        session.execute(select(func.count()).select_from(Alert).limit(1))
    except Exception:  # noqa: BLE001 - reported, not raised
        db_ok = False
    components = {
        "collector": collector,
        "ubuntu_ssh": {"status": "ok" if collector["status"] == "ok" else "error",
                       "detail": "Restricted metrics helper over key-verified SSH"},
        "database": {"status": "ok" if db_ok else "error",
                     "detail": "PostgreSQL reachable" if db_ok else "Database query failed"},
        "backend": {"status": "ok", "detail": "FastAPI serving this request"},
    }
    if collector["status"] != "ok":
        global_status = {"key": "offline", "label": "Monitoring Offline"}
    elif not db_ok:
        global_status = {"key": "degraded", "label": "Partially Degraded"}
    else:
        global_status = {"key": "active", "label": "Monitoring Active"}

    payload: dict[str, Any] = {
        "sampled_at": sampled_at,
        "stale": stale,
        "age_seconds": 0.0,
        "collector": collector,
        "interfaces": interfaces,
        "connections": connections,
        "hosts": hosts,
        "ports": _cached_ports(settings),
        "components": components,
        "global_status": global_status,
        "last_events": last_events,
    }
    with _LOCK:
        _cache["at"] = now_mono
        _cache["payload"] = payload
        _cache["last_good"] = payload
    return payload


def get_talkers(session: Session, *, hours: float = 168, limit: int = 10) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    agg_rows = session.execute(
        select(
            Alert.source_ip,
            func.count(Alert.id).label("events"),
            func.max(Alert.rule_level).label("max_level"),
            func.max(Alert.alert_timestamp).label("last_seen"),
        )
        .where(Alert.alert_timestamp >= since, Alert.source_ip.is_not(None))
        .group_by(Alert.source_ip)
        .order_by(func.count(Alert.id).desc())
        .limit(limit)
    ).all()
    out: list[dict[str, Any]] = []
    for ip_value, events, max_level, last_seen in agg_rows:
        ip_text = str(ip_value)
        top_dest = session.execute(
            select(Alert.destination_ip, func.count(Alert.id).label("cnt"))
            .where(Alert.alert_timestamp >= since, Alert.source_ip == ip_value,
                   Alert.destination_ip.is_not(None))
            .group_by(Alert.destination_ip)
            .order_by(func.count(Alert.id).desc())
            .limit(1)
        ).first()
        protocols = session.execute(
            select(Alert.protocol, func.count(Alert.id).label("cnt"))
            .where(Alert.alert_timestamp >= since, Alert.source_ip == ip_value,
                   Alert.protocol.is_not(None))
            .group_by(Alert.protocol)
            .order_by(func.count(Alert.id).desc())
            .limit(4)
        ).all()
        top_port_row = session.execute(
            select(Alert.destination_port, func.count(Alert.id).label("cnt"))
            .where(Alert.alert_timestamp >= since, Alert.source_ip == ip_value,
                   Alert.destination_port.is_not(None))
            .group_by(Alert.destination_port)
            .order_by(func.count(Alert.id).desc())
            .limit(1)
        ).first()
        out.append({
            "source_ip": ip_text,
            "destination_ip": str(top_dest[0]) if top_dest else None,
            "events": int(events),
            "protocols": [str(p).lower() for p, _ in protocols],
            "max_severity": severity_for_level(int(max_level or 0)),
            "last_seen": _iso(last_seen),
            "top_destination_port": int(top_port_row[0]) if top_port_row else None,
        })
    return out


def get_protocols(session: Session, *, hours: float = 168) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    rows = session.execute(
        select(Alert.protocol, Alert.destination_port, func.count(Alert.id).label("cnt"))
        .where(Alert.alert_timestamp >= since, Alert.source_type == "suricata")
        .group_by(Alert.protocol, Alert.destination_port)
    ).all()
    buckets: dict[str, int] = {}
    for protocol, dest_port, cnt in rows:
        proto = str(protocol or "").lower()
        port = int(dest_port) if dest_port is not None else None
        if proto in {"get", "post", "put", "delete", "patch", "options", "head", "http"}:
            label = "HTTP"
        elif proto == "icmp":
            label = "ICMP"
        elif port == 53:
            label = "DNS"
        elif port == 22:
            label = "SSH"
        elif port == 80:
            label = "HTTP"
        elif port == 443:
            label = "HTTPS/TLS"
        elif proto == "tcp":
            label = "TCP (other ports)"
        elif proto == "udp":
            label = "UDP (other ports)"
        else:
            label = "Other"
        buckets[label] = buckets.get(label, 0) + int(cnt)
    total = sum(buckets.values())
    out = [
        {"label": label, "events": count, "packets": None, "bytes": None,
         "pct": round(count * 100 / total, 1) if total else 0.0}
        for label, count in sorted(buckets.items(), key=lambda kv: -kv[1])
    ]
    return out


def get_timeseries(session: Session, *, hours: float = 168) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    if hours <= 1:
        bucket_expr = func.date_trunc("minute", Alert.alert_timestamp)
    elif hours <= 48:
        bucket_expr = func.date_trunc("hour", Alert.alert_timestamp)
    else:
        bucket_expr = func.date_trunc("day", Alert.alert_timestamp)
    rows = session.execute(
        select(bucket_expr.label("bucket"), Alert.protocol, func.count(Alert.id).label("cnt"))
        .where(Alert.alert_timestamp >= since, Alert.source_type == "suricata")
        .group_by(bucket_expr, Alert.protocol)
        .order_by(bucket_expr)
    ).all()
    merged: dict[str, dict[str, Any]] = {}
    for bucket, protocol, cnt in rows:
        key = _iso(bucket) or ""
        proto = str(protocol or "").lower()
        entry = merged.setdefault(key, {"ts": key, "tcp": 0, "udp": 0, "other": 0, "total": 0})
        slot = "tcp" if proto == "tcp" else ("udp" if proto == "udp" else "other")
        entry[slot] += int(cnt)
        entry["total"] += int(cnt)
    return [merged[k] for k in sorted(merged)]
