"""Taskiq worker broker and background dispatch helpers with asyncio fallback and cancellation watch."""

from __future__ import annotations

import asyncio
import logging

from taskiq import InMemoryBroker
from taskiq_redis import ListQueueBroker

from app.core.browser_visual import run_novnc_apt_install
from app.core.config import get_settings
from app.db.session import init_db
from app.orchestrator.cancellation import run_with_cancellation_watch
from app.orchestrator.pipeline import run_phase_1, run_phase_2

logger = logging.getLogger("aisec.worker")
settings = get_settings()

# Use Redis ListQueueBroker when running with Redis, fallback safely to InMemoryBroker if unavailable
try:
    if settings.REDIS_URL and settings.ENVIRONMENT != "test":
        broker = ListQueueBroker(url=settings.REDIS_URL)
    else:
        broker = InMemoryBroker()
except Exception:
    broker = InMemoryBroker()


@broker.task
async def task_run_phase_1(scan_id: str) -> None:
    await init_db()
    await run_with_cancellation_watch(scan_id, run_phase_1)


@broker.task
async def task_run_phase_2(scan_id: str) -> None:
    await init_db()
    await run_with_cancellation_watch(scan_id, run_phase_2)


@broker.task
async def task_install_novnc() -> None:
    await run_novnc_apt_install()


async def dispatch_phase_1(scan_id: str) -> None:
    if isinstance(broker, ListQueueBroker):
        try:
            await task_run_phase_1.kiq(scan_id)
            return
        except Exception as exc:
            logger.warning("Redis broker unavailable (%s), running Phase 1 in-process.", exc)
    asyncio.create_task(run_with_cancellation_watch(scan_id, run_phase_1))


async def dispatch_phase_2(scan_id: str) -> None:
    if isinstance(broker, ListQueueBroker):
        try:
            await task_run_phase_2.kiq(scan_id)
            return
        except Exception as exc:
            logger.warning("Redis broker unavailable (%s), running Phase 2 in-process.", exc)
    asyncio.create_task(run_with_cancellation_watch(scan_id, run_phase_2))


async def dispatch_install_novnc() -> None:
    if isinstance(broker, ListQueueBroker):
        try:
            await task_install_novnc.kiq()
        except Exception as exc:
            logger.warning("Redis broker unavailable (%s); worker noVNC install skipped.", exc)
