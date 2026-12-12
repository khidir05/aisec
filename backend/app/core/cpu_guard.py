"""Adaptive CPU Governor: monitors real host/container CPU usage and paces scan loops below cap (default 90%)."""

from __future__ import annotations

import asyncio
import ctypes
import os
import sys
import time


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


def _filetime_to_int(ft: _FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _read_linux_cpu_times() -> tuple[int, int] | None:
    try:
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            line = fh.readline()
        if not line.startswith("cpu "):
            return None
        parts = [int(x) for x in line.split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        total = sum(parts)
        return idle, total
    except Exception:
        return None


def _read_windows_cpu_times() -> tuple[int, int] | None:
    if sys.platform != "win32":
        return None
    try:
        idle_t, kernel_t, user_t = _FILETIME(), _FILETIME(), _FILETIME()
        ok = ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle_t),
            ctypes.byref(kernel_t),
            ctypes.byref(user_t),
        )
        if not ok:
            return None
        idle = _filetime_to_int(idle_t)
        total = _filetime_to_int(kernel_t) + _filetime_to_int(user_t)
        return idle, total
    except Exception:
        return None


_LAST_CPU_SAMPLE: tuple[int, int] | None = None
_LAST_CPU_PCT: float = 0.0


def sample_system_cpu_percent() -> float:
    """Measure real host/container CPU utilization (%) via /proc/stat (Linux) or GetSystemTimes (Windows)."""
    global _LAST_CPU_SAMPLE, _LAST_CPU_PCT
    cur = _read_linux_cpu_times() or _read_windows_cpu_times()
    if cur is None:
        return 0.0
    if _LAST_CPU_SAMPLE is None:
        _LAST_CPU_SAMPLE = cur
        time.sleep(0.05)
        cur2 = _read_linux_cpu_times() or _read_windows_cpu_times()
        if cur2 is None:
            return 0.0
        prev = _LAST_CPU_SAMPLE
        _LAST_CPU_SAMPLE = cur2
        cur = cur2
    else:
        prev = _LAST_CPU_SAMPLE
        _LAST_CPU_SAMPLE = cur

    d_idle = max(0, cur[0] - prev[0])
    d_total = cur[1] - prev[1]
    if d_total <= 0:
        return _LAST_CPU_PCT
    busy = max(0.0, min(100.0, (1.0 - (d_idle / d_total)) * 100.0))
    _LAST_CPU_PCT = round(busy, 1)
    return _LAST_CPU_PCT


class CpuGovernor:
    """Bounds concurrency and dynamically yields crawler/runner loops when CPU reaches max_cpu_percent."""

    def __init__(self, max_cpu_percent: int = 90) -> None:
        self.max_cpu_percent = max(25, min(int(max_cpu_percent or 90), 100))

    def max_workers(self) -> int:
        cores = os.cpu_count() or 2
        if self.max_cpu_percent >= 100:
            return cores
        return max(1, int(cores * (self.max_cpu_percent / 100.0)))

    def clamp_concurrency(self, requested: int) -> int:
        req = max(1, int(requested or 1))
        cap = max(1, self.max_workers() * 2)
        return min(req, cap)

    def current_cpu_percent(self) -> float:
        return sample_system_cpu_percent()

    def is_over_budget(self) -> bool:
        if self.max_cpu_percent >= 100:
            return False
        return sample_system_cpu_percent() >= float(self.max_cpu_percent)

    async def pace(self, max_wait_cycles: int = 4) -> bool:
        """Yield execution cleanly while CPU >= max_cpu_percent; returns True if throttling occurred."""
        if self.max_cpu_percent >= 100:
            return False
        throttled = False
        for _ in range(max_wait_cycles):
            usage = sample_system_cpu_percent()
            if usage < float(self.max_cpu_percent):
                break
            throttled = True
            overage = usage - float(self.max_cpu_percent)
            sleep_s = 0.2 if overage < 5 else 0.45
            await asyncio.sleep(sleep_s)
        return throttled
