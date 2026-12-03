"""Adapter for the Rust aisec-proxy intercepting proxy control API."""

from __future__ import annotations

from typing import Any

import httpx

from app.core.config import get_settings
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult


class ProxyAdapter(BaseRunner):
    tool_name = "rust-proxy"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        super().__init__(redactor, log_sink)

    async def sync_scope(self, allowed_scopes: list[str], recording: bool = True) -> bool:
        settings = get_settings()
        if not settings.PROXY_CONTROL_URL or settings.ENVIRONMENT == "test":
            return False
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.post(
                    f"{settings.PROXY_CONTROL_URL.rstrip('/')}/control/scope",
                    json={"recording": recording, "allowed_scopes": allowed_scopes},
                    headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
                )
                return resp.status_code < 400
        except Exception:
            return False

    async def run(self, scope_guard: ScopeGuard) -> RunnerResult:
        result = RunnerResult(source_tool=self.tool_name)
        settings = get_settings()
        if not settings.PROXY_CONTROL_URL or settings.ENVIRONMENT == "test":
            return result

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    f"{settings.PROXY_CONTROL_URL.rstrip('/')}/control/traffic",
                    headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
                )
                if resp.status_code >= 400:
                    return result
                data = resp.json()
                for ep in data.get("endpoints", []):
                    url = ep.get("url", "")
                    if url and scope_guard.is_url_in_scope(url):
                        result.endpoints.append(self.redactor.redact_obj(ep))
                if result.endpoints:
                    await self.emit_log("INFO", f"Ingested {len(result.endpoints)} captured requests from Rust aisec-proxy.")
        except Exception:
            # Proxy container may be offline in local non-Docker runs; fail silently
            pass
        return result
