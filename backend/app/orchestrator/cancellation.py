"""Cooperative and immediate scan cancellation controller (in-process + Redis + DB watcher)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.core.state_machine import ScanState
from app.db.session import get_session_factory
from app.models.entities import ScanJob

_ACTIVE_TASKS: dict[str, set[asyncio.Task[Any]]] = {}
_CANCELLED_LOCAL: set[str] = set()
_REDIS_CLIENT: Any = None


async def _get_redis() -> Any:
    global _REDIS_CLIENT
    settings = get_settings()
    if settings.ENVIRONMENT == "test" or not settings.REDIS_URL:
        return None
    if _REDIS_CLIENT is not None:
        return _REDIS_CLIENT
    try:
        import redis.asyncio as aioredis

        client = aioredis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=0.5,
            socket_timeout=0.5,
        )
        await client.ping()
        _REDIS_CLIENT = client
        return _REDIS_CLIENT
    except Exception:
        return None


def register_scan_task(scan_id: str, task: asyncio.Task[Any]) -> None:
    _ACTIVE_TASKS.setdefault(scan_id, set()).add(task)


def unregister_scan_task(scan_id: str, task: asyncio.Task[Any]) -> None:
    tasks = _ACTIVE_TASKS.get(scan_id)
    if not tasks:
        return
    tasks.discard(task)
    if not tasks:
        _ACTIVE_TASKS.pop(scan_id, None)


def clear_local_cancel_flag(scan_id: str) -> None:
    _CANCELLED_LOCAL.discard(scan_id)


async def is_scan_cancelled(scan_id: str) -> bool:
    if scan_id in _CANCELLED_LOCAL:
        return True
    redis_client = await _get_redis()
    if redis_client is not None:
        try:
            if await redis_client.exists(f"aisec:cancel:{scan_id}"):
                return True
        except Exception:
            pass
    try:
        factory = get_session_factory()
        async with factory() as db:
            row = (await db.execute(select(ScanJob.state).where(ScanJob.id == scan_id))).scalar_one_or_none()
            if row is None or row == ScanState.CANCELLED.value:
                return True
    except Exception:
        pass
    return False


async def signal_scan_cancel(scan_id: str) -> None:
    """Immediately cancel any in-process scan task and broadcast cancellation flag via Redis."""
    _CANCELLED_LOCAL.add(scan_id)
    for task in list(_ACTIVE_TASKS.get(scan_id, ())):
        if not task.done():
            task.cancel()

    redis_client = await _get_redis()
    if redis_client is not None:
        try:
            await redis_client.setex(f"aisec:cancel:{scan_id}", 3600, "1")
        except Exception:
            pass


async def _watch_cancellation(scan_id: str, target_task: asyncio.Task[Any]) -> None:
    while not target_task.done():
        await asyncio.sleep(0.8)
        if target_task.done():
            break
        if await is_scan_cancelled(scan_id):
            target_task.cancel()
            break


async def run_with_cancellation_watch(scan_id: str, coro_fn: Callable[[str], Awaitable[Any]]) -> None:
    """Execute a scan phase coroutine with live cancellation watching."""
    if await is_scan_cancelled(scan_id):
        return

    main_task = asyncio.create_task(coro_fn(scan_id))
    register_scan_task(scan_id, main_task)
    watcher = asyncio.create_task(_watch_cancellation(scan_id, main_task))
    try:
        await main_task
    except asyncio.CancelledError:
        pass
    finally:
        if not watcher.done():
            watcher.cancel()
            try:
                await watcher
            except asyncio.CancelledError:
                pass
        unregister_scan_task(scan_id, main_task)
