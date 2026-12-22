"""Playwright real-browser crawler: UI auto-login, hover/click SPA exploration, and live XHR interception."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import sys
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse

from app.core.browser_visual import ensure_novnc_running
from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor
from app.core.gpu_accel import build_chromium_launch_profile
from app.core.scope_guard import ScopeGuard, is_blocked_address
from app.core.security import LogRedactor
from app.runners.base_runner import LogSink, RunnerResult
from app.runners.crawler import (
    extract_discovered_targets,
    is_javascript_url,
    is_skippable_static_url,
    run_passive_checks,
)

DANGEROUS_CLICK_RE = re.compile(
    r"\b(logout|log\s*out|sign\s*out|signout|keluar|delete|remove|hapus|destroy|drop|truncate|reset|cancel|unsubscribe|revoke|deactivate|checkout|purchase|pay\s*now)\b",
    re.IGNORECASE,
)

TOKEN_STORAGE_KEYS = ("access_token", "token", "jwt", "id_token", "auth_token", "authToken")

DOM_EXTRACT_JS = """
() => {
  const links = [];
  const pushLink = (val) => {
    if (val && typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed) links.push(trimmed);
    }
  };

  for (const el of document.querySelectorAll('a[href], area[href]')) {
    const raw = el.getAttribute('href') || '';
    if (raw.startsWith('#/') || raw.startsWith('#!/')) {
      try {
        pushLink(new URL(raw, window.location.href).href);
      } catch {}
    } else {
      pushLink(el.href || raw);
    }
  }
  for (const el of document.querySelectorAll('iframe[src], frame[src]')) {
    pushLink(el.src || el.getAttribute('src'));
  }
  for (const attr of ['data-href', 'data-url', 'data-to', 'routerlink', 'ng-reflect-router-link']) {
    for (const el of document.querySelectorAll('[' + attr + ']')) {
      pushLink(el.getAttribute(attr));
    }
  }

  const forms = [];
  for (const f of document.querySelectorAll('form')) {
    const action = f.getAttribute('action') || window.location.href;
    const method = (f.getAttribute('method') || 'GET').trim().toUpperCase();
    const inputs = [];
    let hasPassword = false;
    for (const inp of f.querySelectorAll('input, select, textarea')) {
      const t = (inp.getAttribute('type') || 'text').toLowerCase();
      if (t === 'password') hasPassword = true;
      const name = (inp.getAttribute('name') || '').trim();
      if (name) {
        inputs.push([name, inp.value || inp.getAttribute('value') || 'test']);
      }
    }
    forms.push({ action, method, inputs, hasPassword });
  }

  return { links, forms, currentUrl: window.location.href };
}
"""

INTERACTIVE_ELEMENTS_JS = """
() => {
  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const hoverSelectors = [
    'nav a', 'nav button', 'header a', 'header button', 'aside a', 'aside button',
    '[role="menuitem"]', '[aria-haspopup]', '.dropdown', '.dropdown-toggle',
    '.menu-item', '.nav-item', 'button', '[role="button"]', '[role="tab"]'
  ];
  const hoverSeen = new Set();
  const hoverItems = [];
  let hIdx = 0;
  for (const sel of hoverSelectors) {
    for (const el of document.querySelectorAll(sel)) {
      if (hoverSeen.has(el) || !isVisible(el)) continue;
      hoverSeen.add(el);
      const hid = 'h_' + (hIdx++);
      el.setAttribute('data-aisec-hover-id', hid);
      hoverItems.push(hid);
      if (hoverItems.length >= 45) break;
    }
    if (hoverItems.length >= 45) break;
  }

  const clickSelectors = [
    'button', '[role="button"]', '[role="tab"]', '[role="menuitem"]', '[onclick]',
    'a:not([href])', 'a[href=""]', 'a[href="#"]', 'a[href^="javascript:"]', 'a[href^="#/"]', 'a[href^="#!/"]',
    '[data-href]', '[data-url]', '[routerlink]', '[ng-reflect-router-link]'
  ];
  const clickSeen = new Set();
  const clickItems = [];
  let cIdx = 0;
  for (const sel of clickSelectors) {
    for (const el of document.querySelectorAll(sel)) {
      if (clickSeen.has(el) || !isVisible(el) || el.disabled) continue;
      // Do not blindly click submit buttons on login forms containing password inputs
      const parentForm = el.closest('form');
      if (parentForm && parentForm.querySelector('input[type="password"]') && (el.type === 'submit' || el.tagName === 'BUTTON')) {
        continue;
      }
      clickSeen.add(el);
      const txt = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0, 80);
      const href = el.getAttribute('href') || '';
      const cls = typeof el.className === 'string' ? el.className.slice(0, 60) : '';
      const sig = el.tagName + '|' + txt + '|' + (el.getAttribute('role') || '') + '|' + href + '|' + cls;
      const cid = 'c_' + (cIdx++);
      el.setAttribute('data-aisec-click-id', cid);
      clickItems.push({ id: cid, sig, label: txt + ' ' + (el.getAttribute('id') || '') + ' ' + cls });
      if (clickItems.length >= 40) break;
    }
    if (clickItems.length >= 40) break;
  }

  return { hoverItems, clickItems };
}
"""


def canonicalize_browser_url(raw_url: str, base_url: str | None = None) -> str | None:
    """Resolve relative links while preserving SPA hash routes (#/...) and stripping anchor fragments."""
    candidate = (raw_url or "").replace("\x00", "").strip()
    if not candidate:
        return None
    lower = candidate.lower()
    if lower.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "about:")):
        return None
    if candidate == "#":
        return None

    try:
        joined = urljoin(base_url, candidate) if base_url else candidate
        if len(joined) > 2048:
            return None

        parsed = urlparse(joined)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return None

        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return None

        port = parsed.port
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        netloc = f"{hostname}:{port}" if port else hostname

        frag = parsed.fragment or ""
        # Keep SPA hash routes (#/dashboard, #!/items), discard plain anchor fragments (#top)
        kept_frag = frag if frag.startswith(("/", "!/")) else ""

        path = parsed.path or ""
        if path == "/" and not kept_frag:
            path = ""

        segments = [seg for seg in path.split("/") if seg]
        if len(segments) > 25:
            return None

        rebuilt = urlunparse((scheme, netloc, path, "", parsed.query, kept_frag))
        if not kept_frag:
            rebuilt, _ = urldefrag(rebuilt)
        return rebuilt
    except Exception:
        return None


def _parse_cookie_header(cookie_str: str, target_url: str) -> list[dict[str, Any]]:
    parsed = urlparse(target_url)
    host = parsed.hostname or ""
    if not host or not cookie_str:
        return []
    cookies: list[dict[str, Any]] = []
    for part in cookie_str.split(";"):
        if "=" not in part:
            continue
        name, val = part.split("=", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            continue
        cookies.append({"name": name, "value": val, "domain": host, "path": "/"})
    return cookies


def _extract_token_from_json_obj(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for key in TOKEN_STORAGE_KEYS:
            val = obj.get(key)
            if isinstance(val, str) and len(val) >= 8:
                return val
        for val in obj.values():
            found = _extract_token_from_json_obj(val)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _extract_token_from_json_obj(item)
            if found:
                return found
    return None


_CACHED_LAUNCH_KWARGS: tuple[str, str, dict[str, Any], str] | None = None


async def _launch_playwright_browser(
    p: Any,
    gpu_mode: str = "auto",
    browser_view_mode: str = "off",
) -> tuple[Any, str]:
    """Launch Playwright Chromium with optional GUI (noVNC / Windows) and GPU hardware acceleration."""
    global _CACHED_LAUNCH_KWARGS
    profile = build_chromium_launch_profile(gpu_mode)

    want_headless = True
    launch_env: dict[str, str] | None = None
    view_note = "headless"
    if browser_view_mode == "novnc":
        if sys.platform.startswith("linux"):
            vnc_res = ensure_novnc_running()
            if vnc_res.get("ok"):
                want_headless = False
                launch_env = {**os.environ, "DISPLAY": str(vnc_res["display"])}
                view_note = f"noVNC({vnc_res['display']})"
        elif sys.platform == "win32":
            want_headless = False
            view_note = "desktop_gui"

    effective_mode = f"{gpu_mode}:{profile['backend']}:{view_note}"
    if _CACHED_LAUNCH_KWARGS is not None and _CACHED_LAUNCH_KWARGS[0] == effective_mode:
        _, label, kwargs, _ = _CACHED_LAUNCH_KWARGS
        try:
            browser = await p.chromium.launch(**kwargs)
            return browser, label
        except Exception:
            _CACHED_LAUNCH_KWARGS = None

    gpu_info = profile.get("gpu_info") or {}
    gpu_desc = f"{gpu_info.get('vendor', 'GPU')} - {gpu_info.get('device_name', 'hardware')}"
    arg_candidates: list[tuple[str, list[str]]] = []
    if profile["use_gpu"]:
        arg_candidates.append((f"GPU:{profile['backend']} ({gpu_desc})", list(profile["args"])))
    arg_candidates.append(("CPU software rasterizer", list(profile["cpu_fallback_args"])))

    def _with_env(kw: dict[str, Any]) -> dict[str, Any]:
        out = dict(kw)
        if launch_env is not None:
            out["env"] = launch_env
        return out

    last_err: Exception | None = None
    for accel_label, launch_args in arg_candidates:
        for engine_label, base_kw in [
            ("bundled chromium", _with_env({"headless": want_headless, "args": launch_args})),
            ("system chrome", _with_env({"headless": want_headless, "channel": "chrome", "args": launch_args})),
            ("system msedge", _with_env({"headless": want_headless, "channel": "msedge", "args": launch_args})),
        ]:
            try:
                browser = await p.chromium.launch(**base_kw)
                full_label = f"{engine_label} | {accel_label} | {view_note}"
                _CACHED_LAUNCH_KWARGS = (effective_mode, full_label, base_kw, accel_label)
                return browser, full_label
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"No Chromium/Chrome/Edge browser available: {last_err}")


async def _attach_screencast_monitor(
    context: Any,
    page: Any,
    frame_sink: Callable[[dict[str, Any]], Awaitable[None]] | None,
    initial_url: str,
) -> tuple[Callable[[str, str | None], Awaitable[None]], Callable[[], Awaitable[None]]]:
    """Attach throttled CDP screencast (~2 FPS max) plus milestone screenshot helper."""
    state = {"url": initial_url, "action": "Initializing Chromium viewport...", "last_ts": 0.0, "closed": False}

    async def noop_milestone(_action: str, _url: str | None = None) -> None:
        return

    async def noop_stop() -> None:
        return

    if frame_sink is None:
        return noop_milestone, noop_stop

    cdp = None
    emit_tasks: set[asyncio.Task[Any]] = set()

    async def _emit_frame(action: str, url: str, image_b64: str) -> None:
        if state["closed"] or not image_b64:
            return
        try:
            await frame_sink(
                {
                    "type": "browser_frame",
                    "mode": "screencast",
                    "url": url,
                    "action": action,
                    "image_b64": image_b64,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            )
        except Exception:
            pass

    try:
        cdp = await context.new_cdp_session(page)

        def _on_frame(params: dict[str, Any]) -> None:
            sid = params.get("sessionId")
            now = time.monotonic()

            async def _handle() -> None:
                if cdp is not None and sid is not None and not state["closed"]:
                    try:
                        await cdp.send("Page.screencastFrameAck", {"sessionId": sid})
                    except Exception:
                        pass
                if now - float(state["last_ts"]) >= 0.45 and params.get("data"):
                    state["last_ts"] = now
                    await _emit_frame(str(state["action"]), str(page.url or state["url"]), str(params["data"]))

            t = asyncio.create_task(_handle())
            emit_tasks.add(t)
            t.add_done_callback(emit_tasks.discard)

        cdp.on("Page.screencastFrame", _on_frame)
        await cdp.send(
            "Page.startScreencast",
            {"format": "jpeg", "quality": 55, "maxWidth": 1024, "maxHeight": 640, "everyNthFrame": 2},
        )
    except Exception:
        cdp = None

    async def capture_milestone(action: str, target_url: str | None = None) -> None:
        if state["closed"]:
            return
        state["action"] = action
        if target_url:
            state["url"] = target_url
        now = time.monotonic()
        if now - float(state["last_ts"]) < 0.55:
            return
        state["last_ts"] = now
        try:
            jpg = await page.screenshot(type="jpeg", quality=50, timeout=2000)
            b64 = base64.b64encode(jpg).decode("ascii")
            await _emit_frame(action, str(page.url or state["url"]), b64)
        except Exception:
            pass

    async def stop_monitor() -> None:
        state["closed"] = True
        for t in list(emit_tasks):
            if not t.done():
                t.cancel()
        if cdp is not None:
            try:
                await cdp.send("Page.stopScreencast")
            except Exception:
                pass
            try:
                await cdp.detach()
            except Exception:
                pass

    return capture_milestone, stop_monitor


class PlaywrightBrowserCrawler:
    """Real-browser autonomous explorer: renders JS, hovers menus, clicks buttons, intercepts API calls."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        redactor: LogRedactor,
        log_sink: LogSink | None = None,
        source_tool: str = "playwright",
        max_cpu_percent: int = 90,
        gpu_mode: str = "auto",
        browser_view_mode: str = "off",
        frame_sink: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.redactor = redactor
        self.log_sink = log_sink
        self.source_tool = source_tool
        self.cpu_governor = CpuGovernor(max_cpu_percent=max_cpu_percent)
        self.gpu_mode = gpu_mode
        self.browser_view_mode = (browser_view_mode or "off").strip().lower()
        self.frame_sink = frame_sink

    async def _log(self, level: str, msg: str) -> None:
        if self.log_sink:
            await self.log_sink(level, self.source_tool, self.redactor.redact_text(msg))

    @staticmethod
    async def perform_browser_login(
        login_url: str,
        username: str,
        password: str,
        scope_guard: ScopeGuard,
        redactor: LogRedactor,
        gpu_mode: str | None = None,
        browser_view_mode: str | None = None,
        frame_sink: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        """Log in via real Chromium UI form fill + submit button click, returning cookies and tokens."""
        if not scope_guard.is_url_in_scope(login_url):
            return {"ok": False, "error": "Login URL is outside authorized scope."}

        redactor.register(username)
        redactor.register(password)

        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            return {"ok": False, "error": f"Playwright not installed: {exc}"}

        captured_tokens: list[str] = []
        eff_view = (browser_view_mode or get_settings().AISEC_BROWSER_VIEW_MODE or "off").strip().lower()

        try:
            async with async_playwright() as p:
                browser, _label = await _launch_playwright_browser(
                    p,
                    gpu_mode=gpu_mode or get_settings().AISEC_GPU_MODE,
                    browser_view_mode=eff_view,
                )
                context = await browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800})
                page = await context.new_page()
                cap_frame, stop_frame = await _attach_screencast_monitor(
                    context, page, frame_sink if eff_view == "screencast" else None, login_url
                )

                async def on_resp(resp: Any) -> None:
                    try:
                        if not scope_guard.is_url_in_scope(resp.url):
                            return
                        ct = (await resp.all_headers()).get("content-type", "").lower()
                        if "json" in ct:
                            data = await resp.json()
                            tok = _extract_token_from_json_obj(data)
                            if tok:
                                captured_tokens.append(tok)
                    except Exception:
                        pass

                pending_login_tasks: set[asyncio.Task[Any]] = set()

                def _schedule_resp(r: Any) -> None:
                    t = asyncio.create_task(on_resp(r))
                    pending_login_tasks.add(t)
                    t.add_done_callback(pending_login_tasks.discard)

                page.on("response", _schedule_resp)

                await page.goto(login_url, wait_until="domcontentloaded", timeout=15000)
                try:
                    await page.wait_for_load_state("networkidle", timeout=3000)
                except Exception:
                    pass

                pw_loc = page.locator('input[type="password"]:visible').first
                if await pw_loc.count() == 0:
                    await context.close()
                    await browser.close()
                    await asyncio.sleep(0.05)
                    return {"ok": False, "error": "No visible password input found on login page."}

                user_selectors = [
                    'input[type="email"]:visible',
                    'input[name*="email" i]:visible',
                    'input[name*="user" i]:visible',
                    'input[name*="login" i]:visible',
                    'input[type="text"]:visible',
                    'input:not([type]):visible',
                ]
                user_filled = False
                for sel in user_selectors:
                    loc = page.locator(sel).first
                    if await loc.count() > 0:
                        await loc.fill(username)
                        user_filled = True
                        break

                if not user_filled:
                    await context.close()
                    await browser.close()
                    await asyncio.sleep(0.05)
                    return {"ok": False, "error": "No visible username/email input found on login page."}

                await pw_loc.fill(password)

                submit_selectors = [
                    'button[type="submit"]:visible',
                    'input[type="submit"]:visible',
                    'button:has-text("Login"):visible',
                    'button:has-text("Sign in"):visible',
                    'button:has-text("Sign In"):visible',
                    'button:has-text("Masuk"):visible',
                    'button:has-text("Submit"):visible',
                ]
                clicked = False
                for sel in submit_selectors:
                    btn = page.locator(sel).first
                    if await btn.count() > 0:
                        await btn.click(timeout=3000)
                        clicked = True
                        break
                if not clicked:
                    await pw_loc.press("Enter")

                await page.wait_for_timeout(800)
                try:
                    await page.wait_for_load_state("networkidle", timeout=4000)
                except Exception:
                    pass

                if pending_login_tasks:
                    await asyncio.gather(*list(pending_login_tasks), return_exceptions=True)

                # Check localStorage / sessionStorage for JWT or auth tokens
                try:
                    storage_tokens = await page.evaluate(
                        """() => {
                            const found = [];
                            for (const store of [window.localStorage, window.sessionStorage]) {
                                try {
                                    for (let i = 0; i < store.length; i++) {
                                        const k = store.key(i);
                                        const v = store.getItem(k);
                                        if (v && (v.startsWith('eyJ') || /token|jwt|auth/i.test(k))) {
                                            found.push(v);
                                        }
                                    }
                                } catch {}
                            }
                            return found;
                        }"""
                    )
                    for st in storage_tokens or []:
                        if isinstance(st, str) and len(st) >= 8:
                            captured_tokens.append(st)
                except Exception:
                    pass

                cookies = await context.cookies()
                cookie_pairs = [f"{c['name']}={c['value']}" for c in cookies if c.get("name")]
                cookie_str = "; ".join(cookie_pairs)
                bearer_token = captured_tokens[0] if captured_tokens else None
                landed_url = page.url

                if bearer_token:
                    redactor.register(bearer_token)
                if cookie_str:
                    redactor.register(cookie_str)
                    for c in cookies:
                        if c.get("value") and len(c["value"]) >= 6:
                            redactor.register(c["value"])

                await stop_frame()
                await context.close()
                await browser.close()
                await asyncio.sleep(0.05)

                if not bearer_token and not cookie_str and landed_url == login_url:
                    return {"ok": False, "error": "Browser login did not yield session cookies, tokens, or navigation."}

                return {
                    "ok": True,
                    "bearer_token": bearer_token,
                    "cookie": cookie_str or None,
                    "landed_url": landed_url,
                }
        except Exception as exc:
            return {"ok": False, "error": f"Browser login error: {exc}"}

    async def crawl(
        self,
        seed_urls: list[str] | None = None,
        auth_headers: dict[str, str] | None = None,
        max_pages: int = 200,
        max_depth: int = 0,
        extra_tags: list[str] | None = None,
    ) -> RunnerResult:
        """Recursively navigate, hover menus, click buttons/tabs, and intercept XHR/fetch traffic."""
        result = RunnerResult(source_tool=self.source_tool)

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            await self._log("WARN", "Playwright Python package unavailable; skipping headless browser exploration.")
            return result

        safe_max_pages = max(1, min(int(max_pages), 2000))
        safe_max_depth = max(0, int(max_depth))
        base_tags = list(extra_tags or ["browser_crawl"])

        queue: deque[tuple[str, int]] = deque()
        queued: set[str] = set()
        visited: set[str] = set()
        seen_endpoints: set[tuple[str, str, int]] = set()
        header_check_count = [0]
        pending_tasks: set[asyncio.Task[Any]] = set()
        req_start_times: dict[int, float] = {}

        def enqueue_url(raw: str, depth: int) -> None:
            if safe_max_depth > 0 and depth > safe_max_depth:
                return
            canon = canonicalize_browser_url(raw)
            if not canon or not self.scope_guard.is_url_in_scope(canon):
                return
            if is_javascript_url(canon) or is_skippable_static_url(canon):
                return
            if canon in visited or canon in queued:
                return
            queued.add(canon)
            queue.append((canon, depth))

        for s in seed_urls or [self.scope_guard.target_url]:
            enqueue_url(s, depth=0)

        primary_canon = canonicalize_browser_url(self.scope_guard.target_url)

        browser = None
        context = None
        try:
            async with async_playwright() as p:
                browser, launch_label = await _launch_playwright_browser(
                    p,
                    gpu_mode=self.gpu_mode,
                    browser_view_mode=self.browser_view_mode,
                )
                await self._log("INFO", f"Playwright browser crawler started ({launch_label}, max_pages={safe_max_pages}, cpu_cap={self.cpu_governor.max_cpu_percent}%).")

                context = await browser.new_context(
                    ignore_https_errors=True,
                    viewport={"width": 1280, "height": 800},
                    service_workers="block",  # service worker requests would bypass the rate-limited route
                )

                cookie_hdr = (auth_headers or {}).get("Cookie") or (auth_headers or {}).get("cookie")
                if cookie_hdr:
                    parsed_cookies = _parse_cookie_header(cookie_hdr, self.scope_guard.target_url)
                    if parsed_cookies:
                        try:
                            await context.add_cookies(parsed_cookies)
                        except Exception:
                            pass

                blocked_resource_types = (
                    {"media", "font", "manifest"}
                    if self.browser_view_mode in {"screencast", "novnc"}
                    else {"image", "media", "font", "manifest"}
                )

                async def route_handler(route: Any) -> None:
                    req = route.request
                    if req.resource_type in blocked_resource_types or (
                        self.browser_view_mode not in {"screencast", "novnc"} and is_skippable_static_url(req.url)
                    ):
                        await route.abort()
                        return
                    if is_blocked_address(urlparse(req.url).hostname or ""):
                        await route.abort()
                        return
                    in_scope = self.scope_guard.is_url_in_scope(req.url)
                    if in_scope:
                        await self.scope_guard.throttle()
                        req_start_times[id(req)] = time.perf_counter()
                    if auth_headers and in_scope:
                        merged = dict(req.headers)
                        for hk, hv in auth_headers.items():
                            merged[hk] = hv
                        await route.continue_(headers=merged)
                        return
                    await route.continue_()

                await context.route("**/*", route_handler)
                page = await context.new_page()
                capture_milestone, stop_screencast = await _attach_screencast_monitor(
                    context,
                    page,
                    self.frame_sink if self.browser_view_mode == "screencast" else None,
                    self.scope_guard.target_url,
                )

                def on_request(req: Any) -> None:
                    req_start_times[id(req)] = time.perf_counter()

                async def handle_response(resp: Any) -> None:
                    try:
                        req = resp.request
                        url = resp.url
                        if not self.scope_guard.is_url_in_scope(url):
                            return
                        if is_skippable_static_url(url) or is_javascript_url(url):
                            return

                        rtype = req.resource_type
                        if rtype not in {"document", "xhr", "fetch", "other"}:
                            return

                        t0 = req_start_times.pop(id(req), None)
                        latency_ms = int((time.perf_counter() - t0) * 1000) if t0 else 0

                        resp_headers = {k.lower(): v for k, v in (await resp.all_headers()).items()}
                        req_headers = {k.lower(): v for k, v in (await req.all_headers()).items()}
                        content_type = resp_headers.get("content-type", "").lower()
                        is_binary_ct = any(
                            bt in content_type
                            for bt in ("octet-stream", "wasm", "pdf", "zip", "gzip", "image/", "audio/", "video/", "font/")
                        )
                        is_text_ct = any(
                            tt in content_type for tt in ("text/", "json", "xml", "javascript", "xhtml", "urlencoded")
                        )

                        body_text = ""
                        if not is_binary_ct and (is_text_ct or not content_type):
                            try:
                                raw_txt = await resp.text()
                                if "\x00" not in raw_txt[:1024]:
                                    body_text = raw_txt.replace("\x00", "")
                            except Exception:
                                body_text = ""

                        canon_ep = canonicalize_browser_url(url) or url
                        ep_key = (req.method.upper(), canon_ep, resp.status)
                        if ep_key not in seen_endpoints:
                            seen_endpoints.add(ep_key)
                            tags = list(dict.fromkeys([*base_tags, rtype, *(["xhr_api"] if rtype in {"xhr", "fetch"} else [])]))
                            result.endpoints.append(
                                self.redactor.redact_obj(
                                    {
                                        "source_tool": self.source_tool,
                                        "method": req.method.upper(),
                                        "url": canon_ep,
                                        "status_code": resp.status,
                                        "latency_ms": latency_ms,
                                        "request_headers": req_headers,
                                        "request_body": (req.post_data or "")[:800],
                                        "response_headers": resp_headers,
                                        "response_snippet": body_text[:800],
                                        "tags": tags,
                                    }
                                )
                            )
                            await self._log(
                                "INFO",
                                f"[{rtype.upper()}] {req.method.upper()} {resp.status} {canon_ep} ({latency_ms}ms)",
                            )

                            set_cookie_list = [v for k, v in resp_headers.items() if k == "set-cookie"]
                            run_passive_checks(
                                scope_guard=self.scope_guard,
                                redactor=self.redactor,
                                source_tool=self.source_tool,
                                url=canon_ep,
                                status_code=resp.status,
                                headers=resp_headers,
                                raw_set_cookies=set_cookie_list,
                                body=body_text,
                                is_primary_target=(canon_ep == primary_canon),
                                header_check_count=header_check_count,
                                findings=result.findings,
                            )

                        if resp.status in {301, 302, 303, 307, 308} and resp_headers.get("location"):
                            resolved_loc = canonicalize_browser_url(resp_headers["location"], base_url=url)
                            if resolved_loc:
                                await self._log("INFO", f"[REDIRECT] {resp.status} {canon_ep} -> {resolved_loc}")
                                enqueue_url(resolved_loc, depth=1)

                        if body_text and ("json" in content_type or "html" in content_type):
                            extracted = extract_discovered_targets(url, body_text, content_type, self.scope_guard)
                            for nu in extracted["urls"]:
                                enqueue_url(nu, depth=1)
                    except Exception:
                        pass

                def on_response(resp: Any) -> None:
                    task = asyncio.create_task(handle_response(resp))
                    pending_tasks.add(task)
                    task.add_done_callback(pending_tasks.discard)

                def on_popup(popup_page: Any) -> None:
                    async def _capture_popup() -> None:
                        try:
                            await popup_page.wait_for_load_state("domcontentloaded", timeout=3000)
                            if popup_page.url:
                                enqueue_url(popup_page.url, depth=1)
                        except Exception:
                            pass
                        finally:
                            try:
                                await popup_page.close()
                            except Exception:
                                pass

                    t = asyncio.create_task(_capture_popup())
                    pending_tasks.add(t)
                    t.add_done_callback(pending_tasks.discard)

                page.on("request", on_request)
                page.on("response", on_response)
                page.on("popup", on_popup)

                async def harvest_dom(depth: int, base_for_forms: str) -> None:
                    try:
                        dom_data = await page.evaluate(DOM_EXTRACT_JS)
                    except Exception:
                        return
                    cur_u = dom_data.get("currentUrl") or base_for_forms
                    enqueue_url(cur_u, depth=depth)
                    for lnk in dom_data.get("links") or []:
                        resolved = canonicalize_browser_url(lnk, base_url=cur_u)
                        if resolved:
                            enqueue_url(resolved, depth=depth + 1)

                    for form in dom_data.get("forms") or []:
                        action_u = canonicalize_browser_url(form.get("action") or cur_u, base_url=cur_u)
                        if not action_u or not self.scope_guard.is_url_in_scope(action_u):
                            continue
                        method = (form.get("method") or "GET").upper()
                        inputs = form.get("inputs") or []
                        encoded = "&".join(f"{k}={v}" for k, v in inputs)
                        if method == "GET":
                            if encoded:
                                ap = urlparse(action_u)
                                target_get = urlunparse((ap.scheme, ap.netloc, ap.path, "", encoded, ""))
                            else:
                                target_get = action_u
                            enqueue_url(target_get, depth=depth + 1)
                        else:
                            fkey = (method, action_u, 200)
                            if fkey not in seen_endpoints:
                                seen_endpoints.add(fkey)
                                result.endpoints.append(
                                    self.redactor.redact_obj(
                                        {
                                            "source_tool": self.source_tool,
                                            "method": method,
                                            "url": action_u,
                                            "status_code": 200,
                                            "latency_ms": 0,
                                            "request_headers": {"Content-Type": "application/x-www-form-urlencoded"},
                                            "request_body": encoded,
                                            "response_headers": {},
                                            "response_snippet": '<input type="password">' if form.get("hasPassword") else "",
                                            "tags": [*base_tags, "form_discovery", *(["auth_wall"] if form.get("hasPassword") else [])],
                                        }
                                    )
                                )
                                await self._log("INFO", f"[FORM] {method} {action_u} (fields={len(inputs)})")

                limiter = self.scope_guard.rate_limiter
                nav_timeout_ms = max(12000, 60000 // limiter.rps) if limiter else 12000

                while queue and len(visited) < safe_max_pages:
                    await self.cpu_governor.pace()
                    current_url, depth = queue.popleft()
                    if current_url in visited:
                        continue
                    visited.add(current_url)

                    await self._log("INFO", f"[PAGE] depth={depth} GOTO {current_url}")
                    try:
                        await page.goto(current_url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
                        try:
                            await page.wait_for_load_state("networkidle", timeout=400)
                        except Exception:
                            pass
                        await capture_milestone(f"[PAGE] GOTO {current_url}", current_url)
                    except Exception as exc:
                        err_str = str(exc)
                        if "download is starting" in err_str.lower():
                            await self._log("INFO", f"[SKIP] {current_url} triggered a non-HTML file download.")
                            continue
                        result.errors.append(f"Browser navigation failed on {current_url}: {exc}")
                        await self._log("WARN", f"[PAGE] navigation failed on {current_url}: {exc}")
                        continue

                    await harvest_dom(depth, current_url)

                    # Hover pass: trigger dropdowns, flyout menus, and hover-revealed links
                    try:
                        meta = await page.evaluate(INTERACTIVE_ELEMENTS_JS)
                    except Exception:
                        meta = {"hoverItems": [], "clickItems": []}

                    queued_before_hover = len(queued)
                    for h_id in (meta.get("hoverItems") or [])[:45]:
                        try:
                            loc = page.locator(f'[data-aisec-hover-id="{h_id}"]').first
                            if await loc.count() > 0:
                                await loc.scroll_into_view_if_needed(timeout=400)
                                await loc.hover(timeout=500)
                                await page.wait_for_timeout(30)
                        except Exception:
                            pass
                    await harvest_dom(depth, current_url)
                    added_on_hover = len(queued) - queued_before_hover
                    if added_on_hover > 0:
                        await self._log("INFO", f"[HOVER] {current_url} revealed {added_on_hover} new link(s)")

                    # Click pass: trigger SPA buttons, tabs, menus, drawers, and route transitions
                    clicked_sigs: set[str] = set()
                    for _ in range(25):
                        try:
                            click_meta = await page.evaluate(INTERACTIVE_ELEMENTS_JS)
                        except Exception:
                            break

                        next_item: dict[str, str] | None = None
                        for item in click_meta.get("clickItems") or []:
                            sig = item.get("sig", "")
                            label = item.get("label", "")
                            if not sig or sig in clicked_sigs:
                                continue
                            if DANGEROUS_CLICK_RE.search(label):
                                clicked_sigs.add(sig)
                                continue
                            next_item = item
                            break

                        if not next_item:
                            break
                        clicked_sigs.add(next_item["sig"])
                        next_id = next_item["id"]

                        before_url = canonicalize_browser_url(page.url) or page.url
                        try:
                            loc = page.locator(f'[data-aisec-click-id="{next_id}"]').first
                            if await loc.count() == 0:
                                continue
                            await loc.scroll_into_view_if_needed(timeout=400)
                            await loc.click(timeout=1000)
                            await page.wait_for_timeout(120)
                            try:
                                await page.wait_for_load_state("networkidle", timeout=400)
                            except Exception:
                                pass
                        except Exception:
                            continue

                        after_url = canonicalize_browser_url(page.url) or page.url
                        await harvest_dom(depth, after_url)

                        if after_url != before_url:
                            label_txt = " ".join((next_item.get("label") or next_id).split())[:48]
                            await capture_milestone(f'[CLICK] "{label_txt}" -> {after_url}', after_url)
                            await self._log("INFO", f'[CLICK] "{label_txt}" -> {after_url}')
                            enqueue_url(after_url, depth=depth + 1)
                            try:
                                await page.goto(current_url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
                                try:
                                    await page.wait_for_load_state("networkidle", timeout=350)
                                except Exception:
                                    pass
                            except Exception:
                                break

                await stop_screencast()
                if pending_tasks:
                    await asyncio.gather(*list(pending_tasks), return_exceptions=True)
                await context.close()
                context = None
                await browser.close()
                browser = None
                await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._log("WARN", f"Playwright browser crawler skipped/stopped ({exc}); HTTP crawler coverage remains active.")
            return result
        finally:
            for t in list(pending_tasks):
                if not t.done():
                    t.cancel()
            if pending_tasks:
                await asyncio.gather(*list(pending_tasks), return_exceptions=True)

        await self._log(
            "INFO",
            f"Playwright browser exploration finished: visited {len(visited)} page/route(s), captured {len(result.endpoints)} endpoint(s).",
        )
        return result
