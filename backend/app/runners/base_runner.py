"""Base interface and shared result containers for security & performance runners."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from app.core.security import LogRedactor

LogSink = Callable[[str, str, str], Awaitable[None]]  # (level, source, message)


@dataclass
class RunnerResult:
    source_tool: str
    success: bool = True
    findings: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw_output: str = ""


class BaseRunner(ABC):
    tool_name: str = "base"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        self.redactor = redactor
        self._log_sink = log_sink

    async def emit_log(self, level: str, message: str) -> None:
        safe_message = self.redactor.redact_text(message)
        if self._log_sink is not None:
            await self._log_sink(level, self.tool_name, safe_message)

    @abstractmethod
    async def run(self, **kwargs: Any) -> RunnerResult:
        raise NotImplementedError
