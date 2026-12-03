"""OWASP ZAP runner: Spider, AJAX Spider, Passive Scan, Active Scan, with lightweight HTTP fallback."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from app.core.config import get_settings
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult

LINK_RE = re.compile(r'''(?:href|action|src)=["']([^"'#]+)["']''', re.IGNORECASE)
API_HINT_RE = re.compile(r'''["'](/api/[^"'\s<>]+(?:\?[^"'\s<>]+)?)["']''', re.IGNORECASE)


def _map_zap_risk(risk_desc: str | int | None) -> str:
    val = str(risk_desc or "").lower()
    if "high" in val or val == "3":
        return "HIGH"
    if "medium" in val or val == "2":
        return "MEDIUM"
    if "low" in val or val == "1":
        return "LOW"
    return "INFO"


class ZapRunner(BaseRunner):
    tool_name = "zap"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        super().__init__(redactor, log_sink)
        settings = get_settings()
        self.base_url = settings.ZAP_API_URL.rstrip("/")
        self.api_key = settings.ZAP_API_KEY

    async def _zap_get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        resp = await client.get(f"{self.base_url}{path}", params=query)
        resp.raise_for_status()
        return resp.json()

    async def _is_zap_available(self, client: httpx.AsyncClient) -> bool:
        try:
            data = await self._zap_get(client, "/JSON/core/view/version/")
            return "version" in data
        except Exception:
            return False

    async def _poll_status(self, client: httpx.AsyncClient, view_path: str, scan_id: str, timeout_s: int = 90) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            data = await self._zap_get(client, view_path, {"scanId": scan_id})
            status = int(data.get("status", "100"))
            if status >= 100:
                return
            await asyncio.sleep(2.0)

    async def run(self, **kwargs: Any) -> RunnerResult:
        mode = kwargs.get("mode", "phase1")
        if mode == "phase2":
            return await self.run_active_scan(
                scope_guard=kwargs["scope_guard"],
                auth_headers=kwargs.get("auth_headers"),
            )
        return await self.run_discovery(
            scope_guard=kwargs["scope_guard"],
            enable_ajax_spider=kwargs.get("enable_ajax_spider", True),
        )

    async def run_discovery(self, scope_guard: ScopeGuard, enable_ajax_spider: bool = True) -> RunnerResult:
        """Phase 1: Traditional Spider + AJAX Spider + Passive Scan."""
        result = RunnerResult(source_tool=self.tool_name)
        target = scope_guard.target_url

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            if await self._is_zap_available(client):
                await self.emit_log("INFO", f"Connected to OWASP ZAP daemon at {self.base_url}. Starting Traditional Spider on {target}")
                try:
                    spider = await self._zap_get(client, "/JSON/spider/action/scan/", {"url": target, "maxChildren": 40})
                    spider_id = str(spider.get("scan", "0"))
                    await self._poll_status(client, "/JSON/spider/view/status/", spider_id, timeout_s=60)
                    await self.emit_log("INFO", "OWASP ZAP Traditional Spider completed.")

                    if enable_ajax_spider:
                        await self.emit_log("INFO", "Starting OWASP ZAP AJAX Spider for SPA/JS routes...")
                        await self._zap_get(client, "/JSON/ajaxSpider/action/scan/", {"url": target})
                        for _ in range(15):
                            ajax_state = await self._zap_get(client, "/JSON/ajaxSpider/view/status/")
                            if ajax_state.get("status") == "stopped":
                                break
                            await asyncio.sleep(2.0)
                        await self.emit_log("INFO", "OWASP ZAP AJAX Spider finished.")

                    # Wait briefly for passive scanner queue
                    for _ in range(10):
                        pscan = await self._zap_get(client, "/JSON/pscan/view/recordsToScan/")
                        if int(pscan.get("recordsToScan", "0")) == 0:
                            break
                        await asyncio.sleep(1.0)

                    msgs_resp = await self._zap_get(client, "/JSON/core/view/messages/", {"baseurl": target, "start": 0, "count": 150})
                    for msg in msgs_resp.get("messages", []):
                        req_header = msg.get("requestHeader", "")
                        first_line = req_header.splitlines()[0] if req_header else "GET / HTTP/1.1"
                        parts = first_line.split()
                        method = parts[0] if len(parts) >= 1 else "GET"
                        url = parts[1] if len(parts) >= 2 and parts[1].startswith("http") else target
                        if not scope_guard.is_url_in_scope(url):
                            continue
                        resp_header = msg.get("responseHeader", "")
                        status_match = re.search(r"HTTP/\S+\s+(\d{3})", resp_header)
                        status_code = int(status_match.group(1)) if status_match else 200
                        result.endpoints.append(
                            self.redactor.redact_obj(
                                {
                                    "source_tool": "zap",
                                    "method": method.upper(),
                                    "url": url,
                                    "status_code": status_code,
                                    "latency_ms": int(msg.get("rtt", 0) or 0),
                                    "request_headers": {"raw": req_header[:800]},
                                    "request_body": (msg.get("requestBody") or "")[:800],
                                    "response_headers": {"raw": resp_header[:800]},
                                    "response_snippet": (msg.get("responseBody") or "")[:800],
                                    "tags": ["zap_discovery"],
                                }
                            )
                        )

                    alerts_resp = await self._zap_get(client, "/JSON/alert/view/alerts/", {"baseurl": target, "start": 0, "count": 150})
                    result.findings.extend(self._convert_zap_alerts(alerts_resp.get("alerts", []), scope_guard))
                    return result
                except Exception as exc:
                    await self.emit_log("WARN", f"ZAP daemon error ({exc}); falling back to lightweight HTTP discovery.")
            else:
                await self.emit_log("WARN", "OWASP ZAP daemon unreachable; running lightweight built-in HTTP discovery & passive checks.")

            # Lightweight built-in discovery & passive header check fallback
            await self._lightweight_discovery(client, scope_guard, result)
            return result

    async def run_active_scan(
        self,
        scope_guard: ScopeGuard,
        auth_headers: dict[str, str] | None = None,
    ) -> RunnerResult:
        """Phase 2: Authenticated OWASP ZAP Active Scan (or lightweight active checks if ZAP unavailable)."""
        result = RunnerResult(source_tool=self.tool_name)
        target = scope_guard.target_url
        added_rules: list[str] = []

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            if await self._is_zap_available(client):
                try:
                    # Inject Crucial Key headers temporarily into ZAP Replacer
                    for idx, (h_name, h_val) in enumerate((auth_headers or {}).items()):
                        rule_desc = f"aisec_auth_{idx}"
                        await self._zap_get(
                            client,
                            "/JSON/replacer/action/addRule/",
                            {
                                "description": rule_desc,
                                "enabled": "true",
                                "matchType": "REQ_HEADER",
                                "matchRegex": "false",
                                "matchString": h_name,
                                "replacement": h_val,
                            },
                        )
                        added_rules.append(rule_desc)

                    await self.emit_log("INFO", f"Starting OWASP ZAP Active Scan on {target}...")
                    ascan = await self._zap_get(client, "/JSON/ascan/action/scan/", {"url": target, "recurse": "true"})
                    ascan_id = str(ascan.get("scan", "0"))
                    await self._poll_status(client, "/JSON/ascan/view/status/", ascan_id, timeout_s=120)
                    await self.emit_log("INFO", "OWASP ZAP Active Scan completed.")

                    alerts_resp = await self._zap_get(client, "/JSON/alert/view/alerts/", {"baseurl": target, "start": 0, "count": 200})
                    result.findings.extend(self._convert_zap_alerts(alerts_resp.get("alerts", []), scope_guard))
                    return result
                except Exception as exc:
                    await self.emit_log("WARN", f"ZAP Active Scan error ({exc}); continuing with lightweight checks.")
                finally:
                    for rule_desc in added_rules:
                        try:
                            await self._zap_get(client, "/JSON/replacer/action/removeRule/", {"description": rule_desc})
                        except Exception:
                            pass
            else:
                await self.emit_log("INFO", "Running lightweight authenticated passive/header verification (ZAP daemon offline).")
                try:
                    t0 = time.perf_counter()
                    resp = await client.get(target, headers=auth_headers or {})
                    latency_ms = int((time.perf_counter() - t0) * 1000)
                    result.endpoints.append(
                        self.redactor.redact_obj(
                            {
                                "source_tool": "zap",
                                "method": "GET",
                                "url": target,
                                "status_code": resp.status_code,
                                "latency_ms": latency_ms,
                                "request_headers": dict(auth_headers or {}),
                                "request_body": "",
                                "response_headers": dict(resp.headers),
                                "response_snippet": resp.text[:600],
                                "tags": ["phase2_auth_check"],
                            }
                        )
                    )
                except Exception as exc:
                    result.errors.append(f"HTTP auth verification failed: {exc}")
                    await self.emit_log("ERROR", f"HTTP auth verification failed: {exc}")

        return result

    async def _lightweight_discovery(
        self,
        client: httpx.AsyncClient,
        scope_guard: ScopeGuard,
        result: RunnerResult,
    ) -> None:
        settings = get_settings()
        if settings.RUNNER_MODE == "remote" and settings.ENVIRONMENT != "test":
            try:
                async with httpx.AsyncClient(timeout=20.0) as runner_client:
                    resp = await runner_client.post(
                        f"{settings.RUNNER_SERVICE_URL.rstrip('/')}/run/discover",
                        json={
                            "target_url": scope_guard.target_url,
                            "allowed_scopes": scope_guard.allowed_scopes,
                            "max_pages": 25,
                            "headers": {},
                        },
                        headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        result.endpoints.extend(self.redactor.redact_obj(data.get("endpoints", [])))
                        result.findings.extend(self.redactor.redact_obj(data.get("findings", [])))
                        result.errors.extend([self.redactor.redact_text(e) for e in data.get("errors", [])])
                        await self.emit_log("INFO", f"Rust runner discovered {len(result.endpoints)} endpoints.")
                        return
            except Exception as exc:
                await self.emit_log("WARN", f"Rust runner discovery unavailable ({exc}); using Python HTTP fallback.")

        queue = [scope_guard.target_url]
        visited: set[str] = set()
        max_pages = 15

        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited or not scope_guard.is_url_in_scope(url):
                continue
            visited.add(url)

            try:
                t0 = time.perf_counter()
                resp = await client.get(url)
                latency_ms = int((time.perf_counter() - t0) * 1000)
                headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                body_snippet = resp.text[:1500]

                result.endpoints.append(
                    self.redactor.redact_obj(
                        {
                            "source_tool": "zap",
                            "method": "GET",
                            "url": url,
                            "status_code": resp.status_code,
                            "latency_ms": latency_ms,
                            "request_headers": {},
                            "request_body": "",
                            "response_headers": headers_dict,
                            "response_snippet": body_snippet[:800],
                            "tags": ["http_discovery"],
                        }
                    )
                )

                # Passive header checks on root page
                if url == scope_guard.target_url:
                    self._check_security_headers(url, headers_dict, result)

                # Extract in-scope links & API paths
                for match in LINK_RE.findall(resp.text) + API_HINT_RE.findall(resp.text):
                    next_url = urljoin(url + "/", match)
                    if scope_guard.is_url_in_scope(next_url) and next_url not in visited:
                        queue.append(next_url)
            except Exception as exc:
                result.errors.append(f"Discovery failed on {url}: {exc}")
                await self.emit_log("WARN", f"Discovery failed on {url}: {exc}")

    def _check_security_headers(self, url: str, headers: dict[str, str], result: RunnerResult) -> None:
        checks = [
            ("content-security-policy", "Missing Content-Security-Policy Header", "MEDIUM", "Define a strict Content-Security-Policy header to mitigate XSS and data injection."),
            ("x-frame-options", "Missing Anti-clickjacking Header (X-Frame-Options)", "LOW", "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors)."),
            ("x-content-type-options", "X-Content-Type-Options Header Missing", "LOW", "Set X-Content-Type-Options: nosniff."),
        ]
        for header_name, title, severity, remediation in checks:
            if header_name not in headers:
                result.findings.append(
                    {
                        "source_tool": "zap",
                        "category": "Security Misconfiguration",
                        "severity": severity,
                        "title": title,
                        "endpoint": url,
                        "parameter": header_name,
                        "description": f"The HTTP response from {url} does not include the '{header_name}' security header.",
                        "remediation": remediation,
                        "evidence": {"missing_header": header_name},
                        "raw_tool_output": f"Passive check: missing {header_name}",
                    }
                )

    def _convert_zap_alerts(self, alerts: list[dict[str, Any]], scope_guard: ScopeGuard) -> list[dict[str, Any]]:
        converted: list[dict[str, Any]] = []
        for alert in alerts:
            ep = alert.get("url", scope_guard.target_url)
            if not scope_guard.is_url_in_scope(ep):
                continue
            converted.append(
                self.redactor.redact_obj(
                    {
                        "source_tool": "zap",
                        "category": alert.get("name") or alert.get("alert") or "OWASP ZAP Alert",
                        "severity": _map_zap_risk(alert.get("risk")),
                        "title": alert.get("alert") or alert.get("name") or "ZAP Finding",
                        "endpoint": ep,
                        "parameter": alert.get("param") or None,
                        "description": (alert.get("description") or "")[:1500],
                        "remediation": (alert.get("solution") or "")[:1500],
                        "evidence": {
                            "cweid": alert.get("cweid"),
                            "wascid": alert.get("wascid"),
                            "evidence": (alert.get("evidence") or "")[:400],
                            "attack": (alert.get("attack") or "")[:300],
                        },
                        "raw_tool_output": (alert.get("other") or alert.get("evidence") or "")[:1500],
                    }
                )
            )
        return converted
