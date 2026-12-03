"""Real-time scan event broadcaster (in-process WebSockets + optional Redis Pub/Sub)."""

from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict
from typing import Any

from fastapi import WebSocket

from app.core.config import get_settings


class ScanEventHub:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._redis_backoff_until: float = 0.0

    async def connect(self, scan_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._connections[scan_id].add(ws)

    def disconnect(self, scan_id: str, ws: WebSocket) -> None:
        self._connections[scan_id].discard(ws)

    async def broadcast_local(self, scan_id: str, event: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self._connections.get(scan_id, set())):
            try:
                await ws.send_json(event)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(scan_id, ws)

    async def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        await self.broadcast_local(scan_id, event)
        settings = get_settings()
        if settings.ENVIRONMENT == "test" or not settings.REDIS_URL or time.monotonic() < self._redis_backoff_until:
            return
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            await client.publish(f"aisec:events:{scan_id}", json.dumps(event))
            await client.aclose()
        except Exception:
            self._redis_backoff_until = time.monotonic() + 30.0

    async def forward_redis_events(self, scan_id: str, stop_event: asyncio.Event) -> None:
        settings = get_settings()
        if settings.ENVIRONMENT == "test" or not settings.REDIS_URL or time.monotonic() < self._redis_backoff_until:
            return
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            pubsub = client.pubsub()
            await pubsub.subscribe(f"aisec:events:{scan_id}")
            while not stop_event.is_set():
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("data"):
                    try:
                        payload = json.loads(msg["data"])
                        await self.broadcast_local(scan_id, payload)
                    except Exception:
                        pass
                await asyncio.sleep(0.05)
            await pubsub.unsubscribe(f"aisec:events:{scan_id}")
            await client.aclose()
        except Exception:
            pass


event_hub = ScanEventHub()
