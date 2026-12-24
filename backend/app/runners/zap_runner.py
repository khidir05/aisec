"""OWASP ZAP runner: Spider, AJAX Spider, Passive Scan, Active Scan, with deep recursive HTTP fallback."""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult
from app.runners.browser_crawler import PlaywrightBrowserCrawler
from app.runners.crawler import DeepCrawler, canonicalize_url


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

    def __init__(
        self,
        redactor: LogRedactor,
        log_sink: LogSink | None = None,
        max_cpu_percent: int | None = None,
        gpu_mode: str | None = None,
        browser_view_mode: str | None = None,
        frame_sink: Any = None,
    ) -> None:
        super().__init__(redactor, log_sink)
        settings = get_settings()
        self.base_url = settings.ZAP_API_URL.rstrip("/")
        self.api_key = settings.ZAP_API_KEY
        self.max_cpu_percent = max_cpu_percent if max_cpu_percent is not None else settings.AISEC_MAX_CPU_PERCENT
        self.gpu_mode = gpu_mode or settings.AISEC_GPU_MODE
        self.browser_view_mode = browser_view_mode or settings.AISEC_BROWSER_VIEW_MODE
        self.frame_sink = frame_sink
        self.cpu_governor = CpuGovernor(max_cpu_percent=self.max_cpu_percent)

    async def stop_all_scans(self, client: httpx.AsyncClient | None = None) -> None:
        """Best-effort abort of all active OWASP ZAP spiders and active scans."""
        async def _abort(cli: httpx.AsyncClient) -> None:
            for path in (
                "/JSON/spider/action/stopAllScans/",
                "/JSON/ajaxSpider/action/stop/",
                "/JSON/ascan/action/stopAllScans/",
            ):
                try:
                    query = {"apikey": self.api_key} if self.api_key else {}
                    await cli.get(f"{self.base_url}{path}", params=query, timeout=2.0)
                except Exception:
                    pass

        if client is not None:
            await _abort(client)
        else:
            async with httpx.AsyncClient(timeout=2.5) as tmp_client:
                await _abort(tmp_client)

    async def _zap_get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        resp = await client.get(f"{self.base_url}{path}", params=query)
        resp.raise_for_status()
        return resp.json()

    async def _is_zap_available(self, client: httpx.AsyncClient) -> bool:
        settings = get_settings()
        if settings.ENVIRONMENT == "test" and "zap:" in self.base_url:
            return False
        try:
            query = {"apikey": self.api_key} if self.api_key else {}
            resp = await client.get(f"{self.base_url}/JSON/core/view/version/", params=query, timeout=1.5)
            resp.raise_for_status()
            data = resp.json()
            return "version" in data
        except Exception:
            return False

    async def _apply_rate_limit(self, client: httpx.AsyncClient, scope_guard: ScopeGuard) -> str | None:
        """Cap all ZAP outbound traffic at the scan's rate; returns the rule name to remove afterwards."""
        if not scope_guard.rate_limiter:
            return None
        name = f"aisec_rate_{uuid.uuid4().hex[:8]}"
        await self._zap_get(
            client,
            "/JSON/network/action/addRateLimitRule/",
            {
                "description": name,
                "enabled": "true",
                "matchRegex": "true",
                "matchString": ".*",
                "requestsPerSecond": scope_guard.rate_limiter.rps,
                "groupBy": "rule",
            },
        )
        return name

    async def _remove_rate_limit(self, client: httpx.AsyncClient, name: str | None) -> None:
        if name:
            try:
                await self._zap_get(client, "/JSON/network/action/removeRateLimitRule/", {"description": name})
            except Exception:
                pass

    async def _poll_status(self, client: httpx.AsyncClient, view_path: str, scan_id: str, timeout_s: int = 180) -> None:
        deadline = time.monotonic() + timeout_s
        paused = False
        while time.monotonic() < deadline:
            if self.cpu_governor.is_over_budget():
                if not paused and "ascan" in view_path:
                    try:
                        await self._zap_get(client, "/JSON/ascan/action/pauseAllScans/")
                        paused = True
                    except Exception:
                        pass
                await self.cpu_governor.pace(max_wait_cycles=2)
            elif paused and "ascan" in view_path:
                try:
                    await self._zap_get(client, "/JSON/ascan/action/resumeAllScans/")
                    paused = False
                except Exception:
                    pass

            data = await self._zap_get(client, view_path, {"scanId": scan_id})
            status = int(data.get("status", "100"))
            if status >= 100:
                return
            await asyncio.sleep(2.0)
        # Stop it so it cannot keep sending once this scan's rate-limit rule is removed.
        try:
            await self._zap_get(client, view_path.replace("/view/status/", "/action/stop/"), {"scanId": scan_id})
        except Exception:
            pass

    async def _fetch_all_zap_messages(
        self,
        client: httpx.AsyncClient,
        target: str,
        scope_guard: ScopeGuard,
        max_items: int = 2000,
        extra_tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        endpoints: list[dict[str, Any]] = []
        start = 0
        page_size = 200
        tags = list(extra_tags or ["zap_discovery"])

        while start < max_items:
            msgs_resp = await self._zap_get(
                client,
                "/JSON/core/view/messages/",
                {"baseurl": target, "start": start, "count": page_size},
            )
            batch = msgs_resp.get("messages", [])
            if not batch:
                break
            for msg in batch:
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
                endpoints.append(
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
                            "tags": tags,
                        }
                    )
                )
            if len(batch) < page_size:
                break
            start += page_size
        return endpoints

    async def _fetch_all_zap_alerts(
        self,
        client: httpx.AsyncClient,
        target: str,
        scope_guard: ScopeGuard,
        max_items: int = 2000,
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        start = 0
        page_size = 200
        while start < max_items:
            alerts_resp = await self._zap_get(
                client,
                "/JSON/alert/view/alerts/",
                {"baseurl": target, "start": start, "count": page_size},
            )
            batch = alerts_resp.get("alerts", [])
            if not batch:
                break
            alerts.extend(self._convert_zap_alerts(batch, scope_guard))
            if len(batch) < page_size:
                break
            start += page_size
        return alerts

    async def _run_zap_spiders(
        self,
        client: httpx.AsyncClient,
        target: str,
        enable_ajax_spider: bool,
        max_depth: int,
    ) -> None:
        try:
            await self._zap_get(client, "/JSON/spider/action/setOptionMaxDepth/", {"Integer": max_depth})
        except Exception:
            pass

        spider = await self._zap_get(
            client,
            "/JSON/spider/action/scan/",
            {"url": target, "maxChildren": 0, "recurse": "true", "subtreeOnly": "false"},
        )
        spider_id = str(spider.get("scan", "0"))
        await self._poll_status(client, "/JSON/spider/view/status/", spider_id, timeout_s=180)
        await self.emit_log("INFO", "OWASP ZAP Traditional Spider completed.")

        if enable_ajax_spider:
            await self.emit_log("INFO", "Starting OWASP ZAP AJAX Spider for SPA/JS routes...")
            try:
                await self._zap_get(client, "/JSON/ajaxSpider/action/setOptionMaxCrawlDepth/", {"Integer": max_depth})
                await self._zap_get(client, "/JSON/ajaxSpider/action/setOptionMaxDuration/", {"Integer": 3})
            except Exception:
                pass
            await self._zap_get(client, "/JSON/ajaxSpider/action/scan/", {"url": target, "subtreeOnly": "false"})
            for _ in range(90):
                ajax_state = await self._zap_get(client, "/JSON/ajaxSpider/view/status/")
                if ajax_state.get("status") == "stopped":
                    break
                await asyncio.sleep(2.0)
            else:
                await self._zap_get(client, "/JSON/ajaxSpider/action/stop/")
            await self.emit_log("INFO", "OWASP ZAP AJAX Spider finished.")

    async def run(self, **kwargs: Any) -> RunnerResult:
        mode = kwargs.get("mode", "phase1")
        if mode == "phase2":
            return await self.run_active_scan(
                scope_guard=kwargs["scope_guard"],
                auth_headers=kwargs.get("auth_headers"),
                enable_ajax_spider=kwargs.get("enable_ajax_spider", True),
                seed_urls=kwargs.get("seed_urls"),
                max_pages=int(kwargs.get("max_pages", 500)),
                max_depth=int(kwargs.get("max_depth", 0)),
                concurrency=int(kwargs.get("concurrency", 8)),
                enable_deep_crawl=bool(kwargs.get("enable_deep_crawl", True)),
                enable_browser_crawl=bool(kwargs.get("enable_browser_crawl", True)),
                browser_max_pages=int(kwargs.get("browser_max_pages", 200)),
            )
        return await self.run_discovery(
            scope_guard=kwargs["scope_guard"],
            enable_ajax_spider=kwargs.get("enable_ajax_spider", True),
            max_pages=int(kwargs.get("max_pages", 500)),
            max_depth=int(kwargs.get("max_depth", 0)),
            concurrency=int(kwargs.get("concurrency", 8)),
            enable_deep_crawl=bool(kwargs.get("enable_deep_crawl", True)),
            enable_browser_crawl=bool(kwargs.get("enable_browser_crawl", True)),
            browser_max_pages=int(kwargs.get("browser_max_pages", 200)),
        )

    @staticmethod
    def _browser_seed_urls(target: str, endpoints: list[dict[str, Any]], extra_seeds: list[str] | None = None) -> list[str]:
        seeds: list[str] = [target]
        for s in extra_seeds or []:
            if s:
                seeds.append(s)
        for ep in endpoints:
            if ep.get("method") != "GET" or not ep.get("url"):
                continue
            ct = str((ep.get("response_headers") or {}).get("content-type", "")).lower()
            tags = ep.get("tags") or []
            if "xhr_api" in tags:
                continue
            if ct and ("json" in ct or "xml" in ct or "text/plain" in ct) and ep.get("status_code", 200) < 300:
                continue
            seeds.append(ep["url"])
        return list(dict.fromkeys(seeds))

    async def _run_browser_crawl(
        self,
        scope_guard: ScopeGuard,
        result: RunnerResult,
        seed_urls: list[str],
        auth_headers: dict[str, str] | None,
        browser_max_pages: int,
        max_depth: int,
        extra_tags: list[str],
    ) -> list[str]:
        browser = PlaywrightBrowserCrawler(
            scope_guard=scope_guard,
            redactor=self.redactor,
            log_sink=self._log_sink,
            source_tool="playwright",
            max_cpu_percent=self.max_cpu_percent,
            gpu_mode=self.gpu_mode,
            browser_view_mode=self.browser_view_mode,
            frame_sink=self.frame_sink,
        )
        b_res = await browser.crawl(
            seed_urls=seed_urls,
            auth_headers=auth_headers,
            max_pages=browser_max_pages,
            max_depth=max_depth,
            extra_tags=extra_tags,
        )
        new_urls: list[str] = []
        existing_keys = {(e.get("method"), canonicalize_url(e.get("url", "")) or e.get("url"), e.get("status_code")) for e in result.endpoints}
        for ep in b_res.endpoints:
            key = (ep.get("method"), canonicalize_url(ep.get("url", "")) or ep.get("url"), ep.get("status_code"))
            if key not in existing_keys:
                existing_keys.add(key)
                result.endpoints.append(ep)
                if ep.get("method") == "GET" and ep.get("url"):
                    new_urls.append(ep["url"])
        result.findings.extend(b_res.findings)
        result.errors.extend(b_res.errors)
        return new_urls

    async def run_discovery(
        self,
        scope_guard: ScopeGuard,
        enable_ajax_spider: bool = True,
        max_pages: int = 500,
        max_depth: int = 0,
        concurrency: int = 8,
        enable_deep_crawl: bool = True,
        enable_browser_crawl: bool = True,
        browser_max_pages: int = 200,
    ) -> RunnerResult:
        """Phase 1: Traditional Spider + AJAX Spider + Deep Crawler + Playwright Browser Explorer."""
        result = RunnerResult(source_tool=self.tool_name)
        target = scope_guard.target_url

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            if await self._is_zap_available(client):
                await self.emit_log("INFO", f"Connected to OWASP ZAP daemon at {self.base_url}. Starting deep discovery on {target}")
                rate_rule: str | None = None
                try:
                    # Fails closed: if ZAP cannot be rate limited it is not used.
                    rate_rule = await self._apply_rate_limit(client, scope_guard)
                    await self._run_zap_spiders(client, target, enable_ajax_spider=enable_ajax_spider, max_depth=max_depth)

                    # Supplement ZAP with deep JS/sitemap/robots/redirect crawler and seed discovered URLs into ZAP
                    if enable_deep_crawl:
                        crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
                        deep_res = await crawler.crawl(
                            seed_urls=[target],
                            max_pages=max_pages,
                            max_depth=max_depth,
                            concurrency=concurrency,
                            extra_tags=["zap_deep_crawl"],
                        )
                        result.findings.extend(deep_res.findings)
                        result.errors.extend(deep_res.errors)
                        result.endpoints.extend(deep_res.endpoints)

                    if enable_browser_crawl:
                        b_seeds = self._browser_seed_urls(target, result.endpoints)
                        await self._run_browser_crawl(
                            scope_guard=scope_guard,
                            result=result,
                            seed_urls=b_seeds,
                            auth_headers=None,
                            browser_max_pages=browser_max_pages,
                            max_depth=max_depth,
                            extra_tags=["browser_crawl"],
                        )

                    seen_zap_urls: set[str] = set()
                    for ep in result.endpoints:
                        ep_url = ep.get("url", "")
                        if ep.get("method") == "GET" and ep_url and ep_url not in seen_zap_urls:
                            seen_zap_urls.add(ep_url)
                            try:
                                await self._zap_get(client, "/JSON/core/action/accessUrl/", {"url": ep_url, "followRedirects": "false"})
                            except Exception:
                                pass

                    for _ in range(15):
                        pscan = await self._zap_get(client, "/JSON/pscan/view/recordsToScan/")
                        if int(pscan.get("recordsToScan", "0")) == 0:
                            break
                        await asyncio.sleep(1.0)

                    zap_eps = await self._fetch_all_zap_messages(client, target, scope_guard, max_items=max(max_pages * 2, 1000))
                    existing_keys = {(e.get("method"), canonicalize_url(e.get("url", "")) or e.get("url")) for e in result.endpoints}
                    for zep in zap_eps:
                        zkey = (zep.get("method"), canonicalize_url(zep.get("url", "")) or zep.get("url"))
                        if zkey not in existing_keys:
                            existing_keys.add(zkey)
                            result.endpoints.append(zep)

                    result.findings.extend(await self._fetch_all_zap_alerts(client, target, scope_guard, max_items=2000))
                    return result
                except asyncio.CancelledError:
                    await self.stop_all_scans(client)
                    raise
                except Exception as exc:
                    if rate_rule:
                        await self.stop_all_scans(client)
                    await self.emit_log("WARN", f"ZAP daemon error ({exc}); falling back to deep HTTP + Playwright discovery.")
                finally:
                    await self._remove_rate_limit(client, rate_rule)
            else:
                await self.emit_log("WARN", "OWASP ZAP daemon unreachable; running deep HTTP + Playwright browser discovery.")

        await self._lightweight_discovery(
            scope_guard=scope_guard,
            result=result,
            max_pages=max_pages,
            max_depth=max_depth,
            concurrency=concurrency,
            enable_deep_crawl=enable_deep_crawl,
            auth_headers=None,
            seed_urls=None,
            enable_active_probes=False,
        )
        if enable_browser_crawl:
            b_seeds = self._browser_seed_urls(target, result.endpoints)
            await self._run_browser_crawl(
                scope_guard=scope_guard,
                result=result,
                seed_urls=b_seeds,
                auth_headers=None,
                browser_max_pages=browser_max_pages,
                max_depth=max_depth,
                extra_tags=["browser_crawl"],
            )
        return result

    async def run_active_scan(
        self,
        scope_guard: ScopeGuard,
        auth_headers: dict[str, str] | None = None,
        enable_ajax_spider: bool = True,
        seed_urls: list[str] | None = None,
        max_pages: int = 500,
        max_depth: int = 0,
        concurrency: int = 8,
        enable_deep_crawl: bool = True,
        enable_browser_crawl: bool = True,
        browser_max_pages: int = 200,
    ) -> RunnerResult:
        """Phase 2: Post-auth deep re-crawl (HTTP + Playwright hover/click) + Active Scan."""
        result = RunnerResult(source_tool=self.tool_name)
        target = scope_guard.target_url
        added_rules: list[str] = []

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            if await self._is_zap_available(client):
                rate_rule = None
                try:
                    rate_rule = await self._apply_rate_limit(client, scope_guard)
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

                    # Re-crawl with auth headers so post-login pages and links are discovered and scanned
                    if auth_headers:
                        await self.emit_log("INFO", "Re-crawling target with authenticated session to discover post-login URLs...")
                        if enable_deep_crawl:
                            crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
                            seeds = list(dict.fromkeys([target, *(seed_urls or [])]))
                            auth_res = await crawler.crawl(
                                seed_urls=seeds,
                                auth_headers=auth_headers,
                                max_pages=max_pages,
                                max_depth=max_depth,
                                concurrency=concurrency,
                                extra_tags=["phase2_auth_check"],
                            )
                            result.endpoints.extend(auth_res.endpoints)
                            result.findings.extend(auth_res.findings)
                            result.errors.extend(auth_res.errors)
                        if enable_browser_crawl:
                            b_seeds = self._browser_seed_urls(target, result.endpoints, seed_urls)
                            await self._run_browser_crawl(
                                scope_guard=scope_guard,
                                result=result,
                                seed_urls=b_seeds,
                                auth_headers=auth_headers,
                                browser_max_pages=browser_max_pages,
                                max_depth=max_depth,
                                extra_tags=["phase2_auth_check", "browser_crawl"],
                            )
                        for ep in result.endpoints:
                            if ep.get("method") == "GET" and ep.get("url"):
                                try:
                                    await self._zap_get(client, "/JSON/core/action/accessUrl/", {"url": ep["url"], "followRedirects": "false"})
                                except Exception:
                                    pass
                        await self._run_zap_spiders(client, target, enable_ajax_spider=enable_ajax_spider, max_depth=max_depth)

                    await self.emit_log("INFO", f"Starting OWASP ZAP Active Scan on {target} (CPU cap {self.max_cpu_percent}%)...")
                    try:
                        await self._zap_get(
                            client,
                            "/JSON/ascan/action/setOptionThreadPerHost/",
                            {"Integer": max(1, self.cpu_governor.max_workers())},
                        )
                        if self.max_cpu_percent < 95:
                            await self._zap_get(client, "/JSON/ascan/action/setOptionDelayInMs/", {"Integer": 25})
                    except Exception:
                        pass
                    ascan = await self._zap_get(client, "/JSON/ascan/action/scan/", {"url": target, "recurse": "true"})
                    ascan_id = str(ascan.get("scan", "0"))
                    await self._poll_status(client, "/JSON/ascan/view/status/", ascan_id, timeout_s=240)
                    await self.emit_log("INFO", "OWASP ZAP Active Scan completed.")

                    if auth_headers:
                        zap_eps = await self._fetch_all_zap_messages(
                            client,
                            target,
                            scope_guard,
                            max_items=max(max_pages * 2, 1000),
                            extra_tags=["zap_auth_discovery"],
                        )
                        existing_keys = {(e.get("method"), canonicalize_url(e.get("url", "")) or e.get("url")) for e in result.endpoints}
                        for zep in zap_eps:
                            zkey = (zep.get("method"), canonicalize_url(zep.get("url", "")) or zep.get("url"))
                            if zkey not in existing_keys:
                                existing_keys.add(zkey)
                                result.endpoints.append(zep)

                    result.findings.extend(await self._fetch_all_zap_alerts(client, target, scope_guard, max_items=2000))
                    return result
                except asyncio.CancelledError:
                    await self.stop_all_scans(client)
                    raise
                except Exception as exc:
                    if rate_rule:
                        await self.stop_all_scans(client)
                    await self.emit_log("WARN", f"ZAP Active Scan error ({exc}); continuing with deep lightweight checks.")
                finally:
                    await self._remove_rate_limit(client, rate_rule)
                    for rule_desc in added_rules:
                        try:
                            await self._zap_get(client, "/JSON/replacer/action/removeRule/", {"description": rule_desc})
                        except Exception:
                            pass
            else:
                if auth_headers:
                    await self.emit_log("INFO", "Running authenticated deep crawl & Playwright interactive exploration (ZAP daemon offline).")
                    seeds = list(dict.fromkeys([target, *(seed_urls or [])]))
                    await self._lightweight_discovery(
                        scope_guard=scope_guard,
                        result=result,
                        max_pages=max_pages,
                        max_depth=max_depth,
                        concurrency=concurrency,
                        enable_deep_crawl=enable_deep_crawl,
                        auth_headers=auth_headers,
                        seed_urls=seeds,
                        enable_active_probes=True,
                        extra_tags=["phase2_auth_check"],
                    )
                    if enable_browser_crawl:
                        b_seeds = self._browser_seed_urls(target, result.endpoints, seeds)
                        newly_discovered = await self._run_browser_crawl(
                            scope_guard=scope_guard,
                            result=result,
                            seed_urls=b_seeds,
                            auth_headers=auth_headers,
                            browser_max_pages=browser_max_pages,
                            max_depth=max_depth,
                            extra_tags=["phase2_auth_check", "browser_crawl"],
                        )
                        if newly_discovered:
                            crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
                            probe_res = RunnerResult(source_tool="zap")
                            for nu in newly_discovered:
                                probe_res.endpoints.append({"method": "GET", "url": nu})
                            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, headers=auth_headers or {}) as probe_client:
                                await crawler._run_lightweight_active_probes(probe_client, probe_res)
                            result.findings.extend(probe_res.findings)
                else:
                    await self.emit_log("INFO", "Running lightweight active reflection & security verification on discovered URLs (ZAP daemon offline).")
                    crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
                    seeds = list(dict.fromkeys([target, *(seed_urls or [])]))
                    if len(seeds) <= 1 and enable_deep_crawl:
                        await self._lightweight_discovery(
                            scope_guard=scope_guard,
                            result=result,
                            max_pages=max_pages,
                            max_depth=max_depth,
                            concurrency=concurrency,
                            enable_deep_crawl=enable_deep_crawl,
                            auth_headers=None,
                            seed_urls=seeds,
                            enable_active_probes=True,
                            extra_tags=["phase2_active_check"],
                        )
                    else:
                        # Run active reflection checks across all already-discovered parameterized URLs
                        probe_res = RunnerResult(source_tool="zap")
                        for s_url in seeds:
                            if scope_guard.is_url_in_scope(s_url):
                                probe_res.endpoints.append({"method": "GET", "url": s_url})
                        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as probe_client:
                            await crawler._run_lightweight_active_probes(probe_client, probe_res)
                        result.findings.extend(probe_res.findings)

        return result

    async def _lightweight_discovery(
        self,
        scope_guard: ScopeGuard,
        result: RunnerResult,
        max_pages: int = 500,
        max_depth: int = 0,
        concurrency: int = 8,
        enable_deep_crawl: bool = True,
        auth_headers: dict[str, str] | None = None,
        seed_urls: list[str] | None = None,
        enable_active_probes: bool = False,
        extra_tags: list[str] | None = None,
    ) -> None:
        settings = get_settings()
        if settings.RUNNER_MODE == "remote" and settings.ENVIRONMENT != "test" and enable_deep_crawl:
            try:
                rps = scope_guard.rate_limiter.rps if scope_guard.rate_limiter else None
                timeout = 120.0 + (max_pages / rps if rps else 0)
                async with httpx.AsyncClient(timeout=timeout) as runner_client:
                    resp = await runner_client.post(
                        f"{settings.RUNNER_SERVICE_URL.rstrip('/')}/run/discover",
                        json={
                            "target_url": scope_guard.target_url,
                            "allowed_scopes": scope_guard.allowed_scopes,
                            "max_pages": max_pages,
                            "max_depth": max_depth,
                            "concurrency": concurrency,
                            "headers": auth_headers or {},
                            "seed_urls": seed_urls or [],
                            "redact": self.redactor.enabled,
                            "rate_limit_rps": scope_guard.rate_limiter.rps if scope_guard.rate_limiter else None,
                        },
                        headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        rust_eps = self.redactor.redact_obj(data.get("endpoints", []))
                        result.endpoints.extend(rust_eps)
                        result.findings.extend(self.redactor.redact_obj(data.get("findings", [])))
                        result.errors.extend([self.redactor.redact_text(e) for e in data.get("errors", [])])
                        await self.emit_log("INFO", f"Rust runner discovered {len(rust_eps)} endpoints.")
                        for ep in rust_eps[:60]:
                            ep_method = ep.get("method", "GET")
                            ep_status = ep.get("status_code", 200)
                            ep_url = ep.get("url", "")
                            ep_ms = ep.get("latency_ms", 0)
                            await self.emit_log("INFO", f"[CRAWL] {ep_method} {ep_status} {ep_url} ({ep_ms}ms)")
                        if enable_active_probes and result.endpoints:
                            crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
                            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, headers=auth_headers or {}) as probe_client:
                                await crawler._run_lightweight_active_probes(probe_client, result)
                        return
            except Exception as exc:
                await self.emit_log("WARN", f"Rust runner discovery unavailable ({exc}); using Python deep crawler.")

        effective_max_pages = max_pages if enable_deep_crawl else 1
        crawler = DeepCrawler(scope_guard=scope_guard, redactor=self.redactor, log_sink=self._log_sink, source_tool="zap", max_cpu_percent=self.max_cpu_percent)
        crawl_res = await crawler.crawl(
            seed_urls=seed_urls or [scope_guard.target_url],
            auth_headers=auth_headers,
            max_pages=effective_max_pages,
            max_depth=max_depth,
            concurrency=concurrency,
            enable_active_probes=enable_active_probes,
            extra_tags=extra_tags or ["http_discovery"],
        )
        result.endpoints.extend(crawl_res.endpoints)
        result.findings.extend(crawl_res.findings)
        result.errors.extend(crawl_res.errors)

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
