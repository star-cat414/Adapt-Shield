"""Authenticated WebSocket endpoints for live security events (Phase 19).

Auth: the HttpOnly session cookie (same cookie the BFF sets) is verified
server-side before acceptance; invalid tokens are rejected with 4401.
Channels: `all` (default), `network`, `web`, `alerts`, `health`.
The server sends a heartbeat every 25s; clients may send {"ping": true}.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.security import TokenError, decode_access_token
from app.db.session import SessionLocal
from app.models.user import User
from app.services.realtime_hub import hub

logger = logging.getLogger("air.realtime.ws")

router = APIRouter(tags=["realtime"])


_SESSION_FACTORY: Any = None


def _new_session() -> Session:
    return _SESSION_FACTORY() if _SESSION_FACTORY is not None else SessionLocal()


def _authenticate(websocket: WebSocket) -> bool:
    token = websocket.cookies.get("air_session") or websocket.cookies.get("air_access_token")
    if not token:
        return False
    try:
        claims = decode_access_token(token)
    except TokenError:
        return False
    try:
        with _new_session() as session:
            user = session.scalar(
                select(User).where(User.id == claims.user_id).options(selectinload(User.roles))
            )
            if user is None or not user.is_active:
                return False
            if user.password_changed_at is not None:
                if int(claims.issued_at.timestamp()) <= int(user.password_changed_at.timestamp()):
                    return False
    except Exception:  # noqa: BLE001 - DB failure is unauthenticated, never a crash
        return False
    return True


async def _serve(websocket: WebSocket, channel: str) -> None:
    if not _authenticate(websocket):
        await websocket.close(code=4401)
        return
    await hub.connect(websocket, channel)
    try:
        await websocket.send_json({"type": "connected", "channel": channel,
                                   "subscribers": hub.subscriber_count})
        while True:
            try:
                message = await asyncio.wait_for(websocket.receive_json(), timeout=25)
                if isinstance(message, dict) and message.get("ping"):
                    await websocket.send_json({"type": "pong"})
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "heartbeat"})
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect(websocket, channel)


@router.websocket("/ws/security-events")
async def ws_security_events(websocket: WebSocket) -> None:
    await _serve(websocket, "all")


@router.websocket("/ws/network-monitoring")
async def ws_network_monitoring(websocket: WebSocket) -> None:
    await _serve(websocket, "network")


@router.websocket("/ws/web-monitoring")
async def ws_web_monitoring(websocket: WebSocket) -> None:
    await _serve(websocket, "web")
