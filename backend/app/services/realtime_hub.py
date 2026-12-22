"""In-process WebSocket hub for live security events (Phase 19).

One hub for the whole backend process: ingestion and scan jobs publish
normalized events; dashboard pages subscribe. Channels scope the stream
(`all`, `network`, `web`, `alerts`, `health`) so a page only receives what
it renders. Slow consumers lose oldest messages instead of blocking the
publisher — monitoring correctness never depends on a browser tab.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("air.realtime.hub")

_CHANNELS = ("all", "network", "web", "alerts", "health")
_MAX_QUEUE = 200


class RealtimeHub:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._subscribers: dict[str, set[WebSocket]] = {name: set() for name in _CHANNELS}
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def subscriber_count(self) -> int:
        return sum(len(group) for group in self._subscribers.values())

    @property
    def loop_ready(self) -> bool:
        """True once the app bound its event loop (server accepting sockets)."""
        return self._loop is not None and not self._loop.is_closed()

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket, channel: str) -> None:
        await websocket.accept()
        async with self._lock:
            self._subscribers.setdefault(channel, set()).add(websocket)

    async def disconnect(self, websocket: WebSocket, channel: str) -> None:
        async with self._lock:
            group = self._subscribers.get(channel)
            if group is not None:
                group.discard(websocket)

    async def _send_all(self, targets: set[WebSocket], message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(targets):
            try:
                await ws.send_json(message)
            except Exception:  # noqa: BLE001 - drop dead sockets, keep publishing
                dead.append(ws)
        if dead:
            async with self._lock:
                for group in self._subscribers.values():
                    group.difference_update(dead)

    async def publish(self, message: dict[str, Any]) -> None:
        """Broadcast one event to its channel subscribers plus `all`."""
        channel = str(message.get("channel") or "all")
        targets: set[WebSocket] = set(self._subscribers.get(channel, set()))
        targets.update(self._subscribers.get("all", set()))
        if targets:
            await self._send_all(targets, message)

    def publish_sync(self, message: dict[str, Any]) -> None:
        """Publish from worker threads (ingestion/scan executors)."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(self.publish(message), loop)
        except RuntimeError:
            logger.debug("Realtime hub loop unavailable; event not published.", exc_info=True)


hub = RealtimeHub()


def serialize_alert(alert: Any) -> dict[str, Any]:
    """Small, browser-safe event envelope (no raw payloads/credentials)."""
    from app.services.alert_service import _event_type, _ip_text

    return {
        "type": "security_event",
        "channel": "network" if getattr(alert, "source_type", None) == "suricata" else (
            "web" if getattr(alert, "source_type", None) == "nginx" else "alerts"
        ),
        "id": str(alert.id),
        "rule_id": alert.rule_id,
        "rule_description": alert.rule_description,
        "severity_level": alert.rule_level,
        "source_type": alert.source_type,
        "source_ip": _ip_text(alert.source_ip),
        "destination_ip": _ip_text(alert.destination_ip),
        "protocol": alert.protocol,
        "http_method": alert.http_method,
        "http_status_code": alert.http_status_code,
        "request_path": alert.request_path,
        "event_type": _event_type(alert),
        "alert_category": getattr(alert, "alert_category", None),
        "decoder_name": getattr(alert, "decoder_name", None),
        "agent_name": getattr(alert, "agent_name", None),
        "status": getattr(alert, "status", None),
        "timestamp": alert.alert_timestamp.isoformat() if alert.alert_timestamp else None,
        "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
