"""Orchestrator pipeline driving Phase 1, Crucial Key pause/resume, Phase 2, Normalization, and AI Export."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select

from app.ai.exporters import export_docx_file, export_markdown_file, export_pdf_file
from app.ai.report_builder import ReportBuilder
from app.core.auth_exchange import exchange_login_credentials
from app.core.config import get_settings
from app.core.events import event_hub
from app.core.scope_guard import ScopeGuard
from app.core.security import EphemeralKeyStore, LogRedactor, SecretVault, sanitize_pg_obj, sanitize_pg_text
from app.core.state_machine import ScanState, assert_transition
from app.db.session import get_session_factory
from app.models.entities import AppSettings, Finding, NetworkEvent, ProjectCredential, ReportDocument, ScanJob, ScanLog
from app.orchestrator.logic_router import EndpointCandidate, LogicRouter
from app.orchestrator.normalizer import ReportNormalizer
from app.runners.burp_adapter import BurpAdapter
from app.runners.browser_crawler import PlaywrightBrowserCrawler
from app.runners.crawler import canonicalize_url
from app.runners.k6_runner import K6Runner
from app.runners.proxy_adapter import ProxyAdapter
from app.runners.sqlmap_runner import SqlmapRunner
from app.runners.zap_runner import ZapRunner
from app.schemas.finding import PretestReportConfigSchema, ReportFormat, UnifiedReportSchema

ephemeral_store = EphemeralKeyStore()


def _build_auth_materials(creds: dict[str, Any] | None) -> tuple[dict[str, str], str | None]:
    if not creds:
        return {}, None
    headers: dict[str, str] = {}
    for k, v in (creds.get("custom_headers") or {}).items():
        if k and v:
            headers[str(k)] = str(v)

    bearer = creds.get("bearer_token")
    if bearer:
        token_str = str(bearer).strip()
        headers["Authorization"] = token_str if token_str.lower().startswith("bearer ") else f"Bearer {token_str}"
    elif creds.get("username") and creds.get("password"):
        raw = f"{creds['username']}:{creds['password']}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(raw).decode('ascii')}"

    cookie = creds.get("cookie")
    if cookie:
        headers["Cookie"] = str(cookie)
    return headers, str(cookie) if cookie else None


async def _append_log(scan_id: str, phase: str, level: str, source: str, message: str, redactor: LogRedactor) -> None:
    safe_msg = sanitize_pg_text(redactor.redact_text(message))
    factory = get_session_factory()
    async with factory() as db:
        db.add(ScanLog(scan_id=scan_id, phase=phase, level=level, source=source, message=safe_msg))
        await db.commit()
    await event_hub.publish(
        scan_id,
        {
            "type": "log",
            "phase": phase,
            "level": level,
            "source": source,
            "message": safe_msg,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )


class BufferedLogSink:
    """Streams access logs over WebSocket immediately and batches SQLite writes without blocking crawlers."""

    def __init__(self, scan_id: str, phase: str, redactor: LogRedactor) -> None:
        self.scan_id = scan_id
        self.phase = phase
        self.redactor = redactor
        self._pending: list[tuple[str, str, str, str]] = []
        self._flush_lock = asyncio.Lock()

    async def __call__(self, level: str, source: str, msg: str) -> None:
        safe_msg = sanitize_pg_text(self.redactor.redact_text(msg))
        self._pending.append((self.phase, level, source, safe_msg))
        await event_hub.publish(
            self.scan_id,
            {
                "type": "log",
                "phase": self.phase,
                "level": level,
                "source": source,
                "message": safe_msg,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )
        if len(self._pending) >= 20:
            await self.flush()

    async def flush(self) -> None:
        if not self._pending:
            return
        async with self._flush_lock:
            if not self._pending:
                return
            batch = self._pending[:]
            self._pending.clear()
            factory = get_session_factory()
            async with factory() as db:
                db.add_all(
                    [
                        ScanLog(scan_id=self.scan_id, phase=ph, level=lv, source=src, message=msg)
                        for ph, lv, src, msg in batch
                    ]
                )
                await db.commit()


def _make_browser_frame_sink(scan_id: str, redactor: LogRedactor):
    async def _frame_sink(frame: dict[str, Any]) -> None:
        safe_frame = {
            **frame,
            "url": sanitize_pg_text(redactor.redact_text(str(frame.get("url") or ""))),
            "action": sanitize_pg_text(redactor.redact_text(str(frame.get("action") or ""))),
        }
        await event_hub.publish_browser_frame(scan_id, safe_frame)

    return _frame_sink


async def run_phase_1(scan_id: str) -> None:
    factory = get_session_factory()
    redactor = LogRedactor()
    cfg_defaults = get_settings()
    max_cpu_pct = cfg_defaults.AISEC_MAX_CPU_PERCENT
    gpu_mode = cfg_defaults.AISEC_GPU_MODE
    browser_view_mode = cfg_defaults.AISEC_BROWSER_VIEW_MODE

    async with factory() as db:
        app_cfg = await db.get(AppSettings, 1)
        if app_cfg:
            if app_cfg.redact_sensitive_data is not None:
                redactor.enabled = bool(app_cfg.redact_sensitive_data)
            if app_cfg.max_cpu_percent is not None:
                max_cpu_pct = int(app_cfg.max_cpu_percent)
            if app_cfg.gpu_mode:
                gpu_mode = app_cfg.gpu_mode
            if getattr(app_cfg, "browser_view_mode", None):
                browser_view_mode = str(app_cfg.browser_view_mode)

        job = await db.get(ScanJob, scan_id)
        if not job:
            return
        if job.state == ScanState.CANCELLED.value:
            return

        job.state = assert_transition(ScanState(job.state), ScanState.PROCESS_TESTING_PHASE_1).value
        await db.commit()

        target_url = job.target_url
        allowed_scopes = job.allowed_scopes or []
        scan_cfg = job.scan_config or {}
        reuse_cred_id = job.persistent_credential_id

    await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.PROCESS_TESTING_PHASE_1.value})
    await _append_log(scan_id, ScanState.PROCESS_TESTING_PHASE_1.value, "INFO", "orchestrator", f"Phase 1 started for {target_url}", redactor)

    log_sink = BufferedLogSink(scan_id, ScanState.PROCESS_TESTING_PHASE_1.value, redactor)
    try:
        scope_guard = ScopeGuard(
            target_url=target_url,
            allowed_scopes=allowed_scopes,
            authorization_confirmed=True,
            rate_limit_rps=int(scan_cfg.get("rate_limit_rps") or 10),
        )
        await log_sink("INFO", "orchestrator", f"Request rate limit: {scope_guard.rate_limiter.rps} req/s.")

        raw_endpoints: list[dict[str, Any]] = []
        raw_findings: list[dict[str, Any]] = []
        errors: list[str] = []

        frame_sink = _make_browser_frame_sink(scan_id, redactor)
        if scan_cfg.get("enable_zap", True):
            zap = ZapRunner(
                redactor=redactor,
                log_sink=log_sink,
                max_cpu_percent=max_cpu_pct,
                gpu_mode=gpu_mode,
                browser_view_mode=browser_view_mode,
                frame_sink=frame_sink,
            )
            zap_res = await zap.run_discovery(
                scope_guard=scope_guard,
                enable_ajax_spider=scan_cfg.get("enable_ajax_spider", True),
                max_pages=int(scan_cfg.get("crawl_max_pages", 500)),
                max_depth=int(scan_cfg.get("crawl_max_depth", 0)),
                concurrency=int(scan_cfg.get("crawl_concurrency", 8)),
                enable_deep_crawl=bool(scan_cfg.get("enable_deep_crawl", True)),
                enable_browser_crawl=bool(scan_cfg.get("enable_browser_crawl", True)),
                browser_max_pages=int(scan_cfg.get("browser_max_pages", 200)),
            )
            raw_endpoints.extend(zap_res.endpoints)
            raw_findings.extend(zap_res.findings)
            errors.extend(zap_res.errors)

        if scan_cfg.get("burp_import_har") or scan_cfg.get("burp_import_xml"):
            burp = BurpAdapter(redactor=redactor, log_sink=log_sink)
            burp_res = await burp.run(
                scope_guard=scope_guard,
                har_content=scan_cfg.get("burp_import_har"),
                xml_content=scan_cfg.get("burp_import_xml"),
            )
            raw_endpoints.extend(burp_res.endpoints)
            raw_findings.extend(burp_res.findings)
            errors.extend(burp_res.errors)

        if scan_cfg.get("enable_proxy_capture", True):
            proxy_adapter = ProxyAdapter(redactor=redactor, log_sink=log_sink)
            await proxy_adapter.sync_scope(scope_guard.allowed_scopes, recording=True)
            proxy_res = await proxy_adapter.run(scope_guard=scope_guard)
            raw_endpoints.extend(proxy_res.endpoints)

        candidates = [
            EndpointCandidate(
                method=ep.get("method", "GET"),
                url=ep.get("url", target_url),
                status_code=int(ep.get("status_code", 200) or 200),
                latency_ms=int(ep.get("latency_ms", 0) or 0),
                source_tool=ep.get("source_tool", "zap"),
                request_headers=ep.get("request_headers") or {},
                request_body=ep.get("request_body", ""),
                response_headers=ep.get("response_headers") or {},
                response_snippet=ep.get("response_snippet", ""),
                tags=list(ep.get("tags") or []),
            )
            for ep in raw_endpoints
        ]

        router = LogicRouter(scope_guard)
        routing = router.classify_endpoints(
            candidates,
            max_sqlmap_targets=int(scan_cfg.get("sqlmap_max_targets", 50)),
        )

        sqlmap_targets = [
            {
                "method": ep.method,
                "url": ep.url,
                "request_body": ep.request_body,
                "request_headers": ep.request_headers,
            }
            for ep in routing["sqlmap_targets"]
        ]
        k6_targets = [
            {"method": ep.method, "url": ep.url}
            for ep in routing["k6_targets"]
        ]

        # Sync tags back onto raw_endpoints
        for raw_ep, cand in zip(raw_endpoints, candidates):
            raw_ep["tags"] = cand.tags

        await _append_log(
            scan_id,
            ScanState.PROCESS_TESTING_PHASE_1.value,
            "INFO",
            "logic_router",
            f"LogicRouter classified {len(raw_endpoints)} endpoints: {len(sqlmap_targets)} sqlmap candidate(s), {len(k6_targets)} k6 target(s).",
            redactor,
        )

        await log_sink.flush()
        needs_key = bool(routing["needs_crucial_key"]) and not bool(reuse_cred_id)

        async with factory() as db:
            job = await db.get(ScanJob, scan_id)
            if not job or job.state == ScanState.CANCELLED.value:
                return

            job.phase1_context = sanitize_pg_obj(
                {
                    "raw_endpoints": raw_endpoints,
                    "raw_findings": raw_findings,
                    "errors": errors,
                    "sqlmap_targets": sqlmap_targets,
                    "k6_targets": k6_targets,
                }
            )

            if needs_key:
                job.state = assert_transition(ScanState(job.state), ScanState.WAITING_CRUCIAL_KEY).value
                job.crucial_key_prompt = sanitize_pg_obj(routing["crucial_key_prompt"])
                await db.commit()
                await _append_log(
                    scan_id,
                    ScanState.WAITING_CRUCIAL_KEY.value,
                    "WARN",
                    "orchestrator",
                    "Authentication wall detected. Paused in WAITING_CRUCIAL_KEY for user input.",
                    redactor,
                )
                await event_hub.publish(
                    scan_id,
                    {
                        "type": "state_change",
                        "state": ScanState.WAITING_CRUCIAL_KEY.value,
                        "crucial_key_prompt": routing["crucial_key_prompt"],
                    },
                )
                return

            job.state = assert_transition(ScanState(job.state), ScanState.PROCESS_TESTING_CONTINUE).value
            await db.commit()

        await run_phase_2(scan_id)
    except asyncio.CancelledError:
        await _append_log(scan_id, ScanState.CANCELLED.value, "INFO", "orchestrator", "Phase 1 stopped/cancelled cleanly.", redactor)
    except Exception as exc:
        err_text = sanitize_pg_text(f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__)
        async with factory() as db:
            job = await db.get(ScanJob, scan_id)
            if job and job.state not in {ScanState.FAILED.value, ScanState.CANCELLED.value}:
                job.state = ScanState.FAILED.value
                job.error_message = err_text
                await db.commit()
        await _append_log(scan_id, ScanState.FAILED.value, "ERROR", "orchestrator", f"Phase 1 failed: {err_text}", redactor)
        await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.FAILED.value, "error": err_text})
    finally:
        await log_sink.flush()


async def run_phase_2(scan_id: str) -> None:
    factory = get_session_factory()
    redactor = LogRedactor()
    secret_mode = "NONE"
    cfg_defaults = get_settings()
    max_cpu_pct = cfg_defaults.AISEC_MAX_CPU_PERCENT
    gpu_mode = cfg_defaults.AISEC_GPU_MODE
    browser_view_mode = cfg_defaults.AISEC_BROWSER_VIEW_MODE

    async with factory() as db:
        app_cfg = await db.get(AppSettings, 1)
        if app_cfg:
            if app_cfg.redact_sensitive_data is not None:
                redactor.enabled = bool(app_cfg.redact_sensitive_data)
            if app_cfg.max_cpu_percent is not None:
                max_cpu_pct = int(app_cfg.max_cpu_percent)
            if app_cfg.gpu_mode:
                gpu_mode = app_cfg.gpu_mode
            if getattr(app_cfg, "browser_view_mode", None):
                browser_view_mode = str(app_cfg.browser_view_mode)

        job = await db.get(ScanJob, scan_id)
        if not job or job.state == ScanState.CANCELLED.value:
            return
        target_url = job.target_url
        allowed_scopes = job.allowed_scopes or []
        scan_cfg = job.scan_config or {}
        phase1_ctx = job.phase1_context or {}
        secret_mode = job.secret_mode or "NONE"
        cred_id = job.persistent_credential_id
        pretest_cfg = job.pretest_report_config or {}

    creds: dict[str, Any] | None = None
    ephemeral_wiped = False
    final_phase = ScanState.SHOW_REPORTING.value
    log_sink = BufferedLogSink(scan_id, ScanState.PROCESS_TESTING_CONTINUE.value, redactor)
    try:
        if secret_mode == "EPHEMERAL":
            creds = await ephemeral_store.get(scan_id)
        elif cred_id:
            async with factory() as db:
                cred_row = await db.get(ProjectCredential, cred_id)
                if cred_row:
                    creds = SecretVault().decrypt_dict(cred_row.encrypted_payload)

        if creds:
            redactor.register_credentials(creds)

        scope_guard = ScopeGuard(
            target_url=target_url,
            allowed_scopes=allowed_scopes,
            authorization_confirmed=True,
            rate_limit_rps=int(scan_cfg.get("rate_limit_rps") or 10),
        )

        browser_landed_url: str | None = None
        # Auto-login exchange via HTTP API or Playwright real-browser UI login when username/password supplied
        if (
            creds
            and creds.get("username")
            and creds.get("password")
            and creds.get("login_mode", "auto") != "basic"
            and not creds.get("bearer_token")
            and not creds.get("cookie")
        ):
            ex_res: dict[str, Any] = {"ok": False, "error": "No login_endpoint specified"}
            if creds.get("login_endpoint"):
                ex_res = await exchange_login_credentials(
                    login_url=str(creds["login_endpoint"]),
                    username=str(creds["username"]),
                    password=str(creds["password"]),
                    scope_guard=scope_guard,
                    redactor=redactor,
                    username_field=str(creds.get("username_field", "username")),
                    password_field=str(creds.get("password_field", "password")),
                    login_mode=str(creds.get("login_mode", "auto")),
                )

            if ex_res.get("ok"):
                creds = dict(creds)
                if ex_res.get("bearer_token"):
                    creds["bearer_token"] = ex_res["bearer_token"]
                if ex_res.get("cookie"):
                    creds["cookie"] = ex_res["cookie"]
                redactor.register_credentials(creds)
                await _append_log(
                    scan_id,
                    ScanState.PROCESS_TESTING_CONTINUE.value,
                    "INFO",
                    "auth_exchange",
                    f"Login exchange succeeded at {creds['login_endpoint']} (HTTP {ex_res.get('status_code')}).",
                    redactor,
                )
            else:
                # Fallback / SPA UI login via Playwright headless browser
                auth_wall_urls = [
                    str(ep.get("url"))
                    for ep in (phase1_ctx.get("raw_endpoints") or [])
                    if "auth_wall" in (ep.get("tags") or []) and ep.get("url")
                ]
                browser_login_url = str(creds.get("login_endpoint") or (auth_wall_urls[0] if auth_wall_urls else target_url))
                bl_res = await PlaywrightBrowserCrawler.perform_browser_login(
                    login_url=browser_login_url,
                    username=str(creds["username"]),
                    password=str(creds["password"]),
                    scope_guard=scope_guard,
                    redactor=redactor,
                    gpu_mode=gpu_mode,
                    browser_view_mode=browser_view_mode,
                    frame_sink=_make_browser_frame_sink(scan_id, redactor),
                )
                if bl_res.get("ok"):
                    creds = dict(creds)
                    if bl_res.get("bearer_token"):
                        creds["bearer_token"] = bl_res["bearer_token"]
                    if bl_res.get("cookie"):
                        creds["cookie"] = bl_res["cookie"]
                    browser_landed_url = bl_res.get("landed_url")
                    redactor.register_credentials(creds)
                    await _append_log(
                        scan_id,
                        ScanState.PROCESS_TESTING_CONTINUE.value,
                        "INFO",
                        "auth_exchange",
                        f"Playwright browser UI login succeeded at {browser_login_url} (landed on {browser_landed_url}).",
                        redactor,
                    )
                else:
                    await _append_log(
                        scan_id,
                        ScanState.PROCESS_TESTING_CONTINUE.value,
                        "WARN",
                        "auth_exchange",
                        f"Login exchange failed ({ex_res.get('error')}; browser login: {bl_res.get('error')}); falling back to Basic auth header.",
                        redactor,
                    )

        auth_headers, cookie_str = _build_auth_materials(creds)

        await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.PROCESS_TESTING_CONTINUE.value})
        await _append_log(
            scan_id,
            ScanState.PROCESS_TESTING_CONTINUE.value,
            "INFO",
            "orchestrator",
            f"Phase 2 (Continue) started (auth={'present' if creds else 'none'}, mode={secret_mode}).",
            redactor,
        )

        all_findings: list[dict[str, Any]] = list(phase1_ctx.get("raw_findings") or [])
        all_endpoints: list[dict[str, Any]] = list(phase1_ctx.get("raw_endpoints") or [])
        all_errors: list[str] = list(phase1_ctx.get("errors") or [])
        all_metrics: list[dict[str, Any]] = []

        frame_sink = _make_browser_frame_sink(scan_id, redactor)
        if scan_cfg.get("enable_zap", True):
            zap = ZapRunner(
                redactor=redactor,
                log_sink=log_sink,
                max_cpu_percent=max_cpu_pct,
                gpu_mode=gpu_mode,
                browser_view_mode=browser_view_mode,
                frame_sink=frame_sink,
            )
            known_urls = [str(ep.get("url")) for ep in all_endpoints if ep.get("url")]
            if browser_landed_url and scope_guard.is_url_in_scope(browser_landed_url):
                known_urls.insert(0, browser_landed_url)
            zap_p2 = await zap.run_active_scan(
                scope_guard=scope_guard,
                auth_headers=auth_headers,
                enable_ajax_spider=scan_cfg.get("enable_ajax_spider", True),
                seed_urls=known_urls,
                max_pages=int(scan_cfg.get("crawl_max_pages", 500)),
                max_depth=int(scan_cfg.get("crawl_max_depth", 0)),
                concurrency=int(scan_cfg.get("crawl_concurrency", 8)),
                enable_deep_crawl=bool(scan_cfg.get("enable_deep_crawl", True)),
                enable_browser_crawl=bool(scan_cfg.get("enable_browser_crawl", True)),
                browser_max_pages=int(scan_cfg.get("browser_max_pages", 200)),
            )
            all_findings.extend(zap_p2.findings)
            all_endpoints.extend(zap_p2.endpoints)
            all_errors.extend(zap_p2.errors)

        # Deduplicate merged Phase 1 + Phase 2 endpoints and re-classify newly discovered routes
        deduped_endpoints: list[dict[str, Any]] = []
        seen_ep_keys: set[tuple[str, str, int]] = set()
        for ep in all_endpoints:
            m = str(ep.get("method", "GET")).upper()
            u = str(ep.get("url", target_url))
            sc = int(ep.get("status_code", 0) or 0)
            k = (m, canonicalize_url(u) or u, sc)
            if k in seen_ep_keys:
                continue
            seen_ep_keys.add(k)
            deduped_endpoints.append(ep)
        all_endpoints = deduped_endpoints

        p2_candidates = [
            EndpointCandidate(
                method=ep.get("method", "GET"),
                url=ep.get("url", target_url),
                status_code=int(ep.get("status_code", 200) or 200),
                latency_ms=int(ep.get("latency_ms", 0) or 0),
                source_tool=ep.get("source_tool", "zap"),
                request_headers=ep.get("request_headers") or {},
                request_body=ep.get("request_body", ""),
                response_headers=ep.get("response_headers") or {},
                response_snippet=ep.get("response_snippet", ""),
                tags=list(ep.get("tags") or []),
            )
            for ep in all_endpoints
        ]
        p2_routing = LogicRouter(scope_guard).classify_endpoints(
            p2_candidates,
            max_sqlmap_targets=int(scan_cfg.get("sqlmap_max_targets", 50)),
        )
        for ep, cand in zip(all_endpoints, p2_candidates):
            ep["tags"] = cand.tags

        sqlmap_targets = [
            {
                "method": ep.method,
                "url": ep.url,
                "request_body": ep.request_body,
                "request_headers": ep.request_headers,
            }
            for ep in p2_routing["sqlmap_targets"]
        ]
        k6_targets = [
            {"method": ep.method, "url": ep.url}
            for ep in p2_routing["k6_targets"]
        ]
        if not sqlmap_targets and phase1_ctx.get("sqlmap_targets"):
            sqlmap_targets = list(phase1_ctx.get("sqlmap_targets") or [])
        if not k6_targets and phase1_ctx.get("k6_targets"):
            k6_targets = list(phase1_ctx.get("k6_targets") or [])

        await _append_log(
            scan_id,
            ScanState.PROCESS_TESTING_CONTINUE.value,
            "INFO",
            "logic_router",
            f"Phase 2 routing across {len(all_endpoints)} total endpoint(s): {len(sqlmap_targets)} sqlmap target(s), {len(k6_targets)} k6 target(s).",
            redactor,
        )

        if scan_cfg.get("enable_sqlmap", True):
            sqlmap = SqlmapRunner(redactor=redactor, log_sink=log_sink, max_cpu_percent=max_cpu_pct)
            sql_res = await sqlmap.run(
                scope_guard=scope_guard,
                targets=sqlmap_targets,
                auth_headers=auth_headers,
                cookie=cookie_str,
                risk=int(scan_cfg.get("sqlmap_risk", 1)),
                level=int(scan_cfg.get("sqlmap_level", 1)),
            )
            all_findings.extend(sql_res.findings)
            all_errors.extend(sql_res.errors)

        if not k6_targets:
            k6_targets = [{"method": "GET", "url": target_url}]
        if scan_cfg.get("enable_k6", True):
            k6 = K6Runner(redactor=redactor, log_sink=log_sink)
            k6_res = await k6.run(
                scope_guard=scope_guard,
                targets=k6_targets,
                vus=int(scan_cfg.get("k6_vus", 15)),
                duration_seconds=int(scan_cfg.get("k6_duration_seconds", 15)),
                auth_headers=auth_headers,
                steps=int(scan_cfg.get("k6_steps", 5)),
                max_cpu_percent=max_cpu_pct,
            )
            all_findings.extend(k6_res.findings)
            all_metrics.extend(k6_res.metrics)
            all_errors.extend(k6_res.errors)

        await log_sink.flush()
        normalizer = ReportNormalizer(redactor=redactor)
        unified = normalizer.build_unified_report(
            scan_id=scan_id,
            target_url=target_url,
            raw_findings=all_findings,
            raw_endpoints=all_endpoints,
            raw_metrics=all_metrics,
            errors=all_errors,
            sqlmap_candidate_count=len(sqlmap_targets),
        )
        unified_dict = sanitize_pg_obj(unified.model_dump(mode="json"))

        async with factory() as db:
            job = await db.get(ScanJob, scan_id)
            if not job or job.state == ScanState.CANCELLED.value:
                return

            await db.execute(delete(Finding).where(Finding.scan_id == scan_id))
            await db.execute(delete(NetworkEvent).where(NetworkEvent.scan_id == scan_id))

            for f in unified.findings:
                db.add(
                    Finding(
                        scan_id=scan_id,
                        finding_code=f.id,
                        source_tool=sanitize_pg_text(f.source_tool),
                        category=sanitize_pg_text(f.category),
                        severity=f.severity.value,
                        title=sanitize_pg_text(f.title),
                        endpoint=sanitize_pg_text(f.endpoint),
                        parameter=sanitize_pg_text(f.parameter) if f.parameter else None,
                        description=sanitize_pg_text(f.description),
                        remediation=sanitize_pg_text(f.remediation),
                        evidence=sanitize_pg_obj(f.evidence),
                        raw_tool_output=sanitize_pg_text(f.raw_tool_output),
                    )
                )

            for ep in unified.endpoints:
                db.add(
                    NetworkEvent(
                        scan_id=scan_id,
                        source_tool=sanitize_pg_text(ep.source_tool),
                        method=sanitize_pg_text(ep.method),
                        url=sanitize_pg_text(ep.url),
                        status_code=ep.status_code,
                        latency_ms=ep.latency_ms,
                        request_headers=sanitize_pg_obj(ep.request_headers),
                        request_body=sanitize_pg_text(ep.request_body),
                        response_headers=sanitize_pg_obj(ep.response_headers),
                        response_snippet=sanitize_pg_text(ep.response_snippet),
                        tags=sanitize_pg_obj(ep.tags),
                    )
                )

            if secret_mode == "EPHEMERAL" and not ephemeral_wiped:
                await ephemeral_store.wipe(scan_id)
                creds = None
                ephemeral_wiped = True

            job.unified_report = unified_dict
            job.state = assert_transition(ScanState(job.state), ScanState.SHOW_REPORTING).value
            job.finished_at = datetime.now(timezone.utc)
            await db.commit()

        await _append_log(
            scan_id,
            ScanState.SHOW_REPORTING.value,
            "INFO",
            "normalizer",
            f"Unified report ready ({len(unified.findings)} findings, {len(unified.endpoints)} endpoints).",
            redactor,
        )
        await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.SHOW_REPORTING.value})

        if pretest_cfg.get("auto_export"):
            await export_scan_document(scan_id=scan_id, override_config=None)

    except asyncio.CancelledError:
        final_phase = ScanState.CANCELLED.value
        await _append_log(scan_id, ScanState.CANCELLED.value, "INFO", "orchestrator", "Phase 2 stopped/cancelled cleanly.", redactor)
    except Exception as exc:
        final_phase = ScanState.FAILED.value
        err_text = sanitize_pg_text(f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__)
        async with factory() as db:
            job = await db.get(ScanJob, scan_id)
            if job and job.state not in {ScanState.FAILED.value, ScanState.CANCELLED.value}:
                job.state = ScanState.FAILED.value
                job.error_message = err_text
                await db.commit()
        await _append_log(scan_id, ScanState.FAILED.value, "ERROR", "orchestrator", f"Phase 2 failed: {err_text}", redactor)
        await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.FAILED.value, "error": err_text})
    finally:
        await log_sink.flush()
        # Strict Ephemeral wipe guarantee regardless of outcome
        if secret_mode == "EPHEMERAL":
            if not ephemeral_wiped:
                await ephemeral_store.wipe(scan_id)
                creds = None
            await _append_log(
                scan_id,
                final_phase,
                "INFO",
                "security",
                "Ephemeral Crucial Key wiped from memory and temporary store.",
                redactor,
            )


async def export_scan_document(scan_id: str, override_config: dict[str, Any] | None = None) -> ReportDocument:
    factory = get_session_factory()
    redactor = LogRedactor()

    async with factory() as db:
        app_cfg = await db.get(AppSettings, 1)
        if app_cfg and app_cfg.redact_sensitive_data is not None:
            redactor.enabled = bool(app_cfg.redact_sensitive_data)

        job = await db.get(ScanJob, scan_id)
        if not job or not job.unified_report:
            raise ValueError("Scan report is not available for export yet.")

        merged_cfg = dict(job.pretest_report_config or {})
        override_ai: dict[str, Any] = {}
        if override_config:
            for k, v in override_config.items():
                if k == "ai" and isinstance(v, dict):
                    override_ai = {ak: av for ak, av in v.items() if av is not None}
                elif v is not None:
                    merged_cfg[k] = v

        merged_ai = dict(merged_cfg.get("ai") or {})
        merged_ai.update(override_ai)
        if app_cfg:
            if not override_ai.get("base_url") and app_cfg.ai_base_url:
                merged_ai["base_url"] = app_cfg.ai_base_url
            if not override_ai.get("model") and not merged_ai.get("model") and app_cfg.ai_model:
                merged_ai["model"] = app_cfg.ai_model
        if merged_ai:
            merged_cfg["ai"] = merged_ai

        pretest = PretestReportConfigSchema(**merged_cfg)
        if not pretest.ai.api_key:
            if app_cfg and app_cfg.ai_api_key_encrypted:
                decrypted = SecretVault().decrypt_dict(app_cfg.ai_api_key_encrypted)
                pretest.ai.api_key = decrypted.get("api_key", "")
        if pretest.ai.api_key:
            redactor.register(pretest.ai.api_key)
        unified = UnifiedReportSchema(**job.unified_report)

        if job.state == ScanState.SHOW_REPORTING.value:
            job.state = assert_transition(ScanState(job.state), ScanState.EXPORT_REPORTING_INTO_DOCUMENT).value
            await db.commit()

    await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.EXPORT_REPORTING_INTO_DOCUMENT.value})
    builder = ReportBuilder(redactor=redactor)
    markdown_text, used_ai = await builder.build_markdown(unified, pretest)

    async with factory() as db:
        doc = ReportDocument(
            scan_id=scan_id,
            format=pretest.format.value,
            language=pretest.language,
            ai_endpoint=pretest.ai.base_url if used_ai else "deterministic-fallback",
            ai_model=pretest.ai.model if used_ai else "none",
            content_markdown=markdown_text,
        )
        db.add(doc)
        await db.flush()

        if pretest.format == ReportFormat.PDF:
            path = export_pdf_file(doc.id, markdown_text)
        elif pretest.format == ReportFormat.DOCX:
            path = export_docx_file(doc.id, markdown_text)
        else:
            path = export_markdown_file(doc.id, markdown_text)

        doc.file_path = str(path)
        job = await db.get(ScanJob, scan_id)
        if job and job.state == ScanState.EXPORT_REPORTING_INTO_DOCUMENT.value:
            job.state = assert_transition(ScanState(job.state), ScanState.COMPLETED).value
        await db.commit()
        await db.refresh(doc)

    await _append_log(
        scan_id,
        ScanState.COMPLETED.value,
        "INFO",
        "exporter",
        f"Exported {pretest.format.value} document ({doc.id}) using {'AI endpoint' if used_ai else 'grounded fallback'}.",
        redactor,
    )
    await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.COMPLETED.value, "document_id": doc.id})
    return doc
