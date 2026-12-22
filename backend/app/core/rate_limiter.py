"""Request pacing shared by every in-process engine of a scan."""

from __future__ import annotations

import asyncio
import time


class RateLimiter:
    """Token bucket with a burst of one: at most `rps` requests per second, evenly spaced."""

    def __init__(self, rps: int) -> None:
        self.rps = rps
        self._interval = 1.0 / rps
        self._next_slot = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            delay = self._next_slot - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            self._next_slot = time.monotonic() + self._interval
