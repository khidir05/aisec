"""Deep recursive in-scope web crawler, URL/form/JS extractor, and passive/lightweight-active checker."""

from __future__ import annotations

import asyncio
import html
import json
import re
import time
from collections import deque
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlparse, urlunparse

import httpx

from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import LogSink, RunnerResult

# F-11: never buffer more than this from a single response, so a huge or
# slow-drip target cannot OOM the worker.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


async def fetch_capped(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """GET url streaming, aborting once the body passes MAX_RESPONSE_BYTES."""
    async with client.stream("GET", url) as resp:
        declared = resp.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
            return httpx.Response(resp.status_code, headers=resp.headers, content=b"")
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            body.extend(chunk)
            if len(body) >= MAX_RESPONSE_BYTES:
                break
        return httpx.Response(resp.status_code, headers=resp.headers, content=bytes(body[:MAX_RESPONSE_BYTES]))

SKIP_CRAWL_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".svg",
        ".bmp",
        ".tiff",
        ".avif",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp4",
        ".mp3",
        ".wav",
        ".ogg",
        ".webm",
        ".avi",
        ".mov",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".dmg",
        ".iso",
        ".css",
        ".scss",
        ".less",
        ".map",
        ".webmanifest",
        ".manifest",
        ".wasm",
        ".apk",
        ".ipa",
        ".deb",
        ".rpm",
        ".msi",
        ".csv",
        ".xls",
        ".xlsx",
        ".doc",
        ".docx",
        ".ppt",
        ".pptx",
    }
)

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs"})

MIME_PREFIX_EXCLUSIONS = (
    "/application/",
    "/text/",
    "/image/",
    "/font/",
    "/audio/",
    "/video/",
    "/multipart/",
    "/x-",
)

ATTR_LINK_RE = re.compile(
    r"""(?:href|action|src|data-url|data-href|data-src|data-endpoint|formaction|poster)\s*=\s*(?:["']([^"']+)["']|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["'][^"']*?url\s*=\s*([^"'\s;>]+)["']""",
    re.IGNORECASE,
)
SRCSET_RE = re.compile(r"""srcset\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ABS_URL_RE = re.compile(r"""https?://[^\s"'`<>()\\{}\[\]]+""", re.IGNORECASE)
JS_CALL_PATH_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch|request)|\.open|\$\.(?:get|post|ajax)|router\.(?:push|replace)|navigate)\(\s*["']([^"'\s<>]+)["']""",
    re.IGNORECASE,
)
JS_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href|\.assign|\.replace)?\s*=?\s*\(?\s*["']([^"'\s<>]+)["']""",
    re.IGNORECASE,
)
QUOTED_PATH_RE = re.compile(
    r"""["'](/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.{}:-]+)*(?:\?[^"'\s<>]+)?)["']"""
)
SITEMAP_LOC_RE = re.compile(r"""<loc>\s*([^<\s]+)\s*</loc>""", re.IGNORECASE)

SQL_ERROR_PATTERNS = (
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"sqlite3\.operationalerror", re.IGNORECASE),
    re.compile(r"pg::syntaxerror|psycopg2\..*error", re.IGNORECASE),
    re.compile(r"ora-\d{5}", re.IGNORECASE),
    re.compile(r"unclosed quotation mark after the character string", re.IGNORECASE),
    re.compile(r"sqlstate\[\w+\]", re.IGNORECASE),
)
STACK_TRACE_PATTERNS = (
    re.compile(r"traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r"fatal error:.* on line \d+", re.IGNORECASE),
    re.compile(r"exception in thread [\"']\w+[\"']", re.IGNORECASE),
)
SECRET_LEAK_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)
REDIRECT_PARAM_NAMES = frozenset({"next", "url", "redirect", "redirect_uri", "return", "return_to", "goto", "dest"})


def is_skippable_static_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_CRAWL_EXTENSIONS)


def is_javascript_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in JS_EXTENSIONS)


def canonicalize_url(raw_url: str, base_url: str | None = None) -> str | None:
    """Resolve relative references, strip fragments, normalize host/default port, and reject crawler traps."""
    candidate = (raw_url or "").replace("\x00", "").strip()
    if not candidate:
        return None

    lower_cand = candidate.lower()
    if lower_cand.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "#")):
        return None

    try:
        joined = urljoin(base_url, candidate) if base_url else candidate
        defragged, _ = urldefrag(joined)
        if len(defragged) > 2048:
            return None

        parsed = urlparse(defragged)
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
        path = parsed.path or ""
        if path == "/":
            path = ""

        # Guard against infinite repeating-segment path traps (e.g. /a/a/a/a/a)
        segments = [seg for seg in path.split("/") if seg]
        if len(segments) > 25:
            return None
        if len(segments) >= 5:
            streak = 1
            for idx in range(1, len(segments)):
                if segments[idx] == segments[idx - 1]:
                    streak += 1
                    if streak > 3:
                        return None
                else:
                    streak = 1

        return urlunparse((scheme, netloc, path, "", parsed.query, ""))
    except Exception:
        return None


class _FormAndLinkHTMLParser(HTMLParser):
    """Lightweight HTML parser capturing links, scripts, iframes, and forms with input fields."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._active_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}

        if t in {"a", "area", "link"} and attr_map.get("href"):
            self.links.append(attr_map["href"])
        elif t in {"iframe", "frame", "embed"} and attr_map.get("src"):
            self.links.append(attr_map["src"])
        elif t == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
        elif t == "form":
            self._active_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method") or "GET").strip().upper(),
                "inputs": [],
                "has_password": False,
            }
            if attr_map.get("action"):
                self.links.append(attr_map["action"])
        elif self._active_form is not None and t in {"input", "select", "textarea", "button"}:
            name = attr_map.get("name", "").strip()
            input_type = attr_map.get("type", "text").strip().lower()
            if input_type == "password":
                self._active_form["has_password"] = True
            if name:
                val = attr_map.get("value") or "test"
                self._active_form["inputs"].append((name, val))
        elif attr_map.get("data-url"):
            self.links.append(attr_map["data-url"])
        elif attr_map.get("data-href"):
            self.links.append(attr_map["data-href"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None


def _is_valid_js_path_hint(path: str) -> bool:
    lower = path.lower()
    if lower.startswith("//") or any(lower.startswith(prefix) for prefix in MIME_PREFIX_EXCLUSIONS):
        return False
    if any(ch in path for ch in ("*", "\\", "${", "`")):
        return False
    if len(path) < 2 or len(path) > 300:
        return False
    return True


def _extract_json_urls(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 6 or len(out) > 200:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                kl = str(k).lower()
                if v.startswith(("http://", "https://")) or (
                    v.startswith("/") and kl in {"url", "href", "next", "prev", "link", "path", "endpoint", "redirect"}
                ):
                    out.append(v)
            else:
                _extract_json_urls(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:100]:
            _extract_json_urls(item, out, depth + 1)


def extract_discovered_targets(
    base_url: str,
    body: str,
    content_type: str,
    scope_guard: ScopeGuard,
) -> dict[str, Any]:
    """Extract crawlable URLs, script URLs, and form candidates from HTML, JS, JSON, or XML."""
    raw_refs: list[str] = []
    script_refs: list[str] = []
    form_candidates: list[dict[str, Any]] = []

    ct_lower = (content_type or "").lower()
    is_html = "html" in ct_lower or ("<html" in body[:500].lower() or "<a " in body[:1000].lower() or "<form" in body[:1500].lower())
    is_js = "javascript" in ct_lower or is_javascript_url(base_url)
    is_json = "json" in ct_lower
    is_xml = "xml" in ct_lower or "<urlset" in body[:500].lower() or "<sitemapindex" in body[:500].lower()

    if is_html:
        parser = _FormAndLinkHTMLParser()
        try:
            parser.feed(body)
            parser.close()
        except Exception:
            pass

        raw_refs.extend(parser.links)
        script_refs.extend(parser.scripts)

        for form in parser.forms:
            action_url = canonicalize_url(form["action"] or base_url, base_url=base_url)
            if not action_url or not scope_guard.is_url_in_scope(action_url):
                continue
            inputs = form["inputs"]
            encoded = urlencode(inputs) if inputs else ""
            if form["method"] == "GET":
                if encoded:
                    ap = urlparse(action_url)
                    raw_refs.append(urlunparse((ap.scheme, ap.netloc, ap.path, "", encoded, "")))
                else:
                    raw_refs.append(action_url)
            else:
                form_candidates.append(
                    {
                        "source_tool": "zap",
                        "method": form["method"],
                        "url": action_url,
                        "status_code": 200,
                        "latency_ms": 0,
                        "request_headers": {"Content-Type": "application/x-www-form-urlencoded"},
                        "request_body": encoded,
                        "response_headers": {},
                        "response_snippet": "<input type=\"password\">" if form["has_password"] else "",
                        "tags": ["form_discovery", "auth_wall"] if form["has_password"] else ["form_discovery"],
                    }
                )

        for m1, m2 in ATTR_LINK_RE.findall(body):
            ref = html.unescape(m1 or m2)
            if ref:
                raw_refs.append(ref)
        for m in META_REFRESH_RE.findall(body):
            raw_refs.append(html.unescape(m))
        for srcset in SRCSET_RE.findall(body):
            for part in html.unescape(srcset).split(","):
                tok = part.strip().split()
                if tok:
                    raw_refs.append(tok[0])

    if is_html or is_js:
        for m in JS_CALL_PATH_RE.findall(body):
            raw_refs.append(m)
        for m in JS_REDIRECT_RE.findall(body):
            raw_refs.append(m)
        for m in QUOTED_PATH_RE.findall(body):
            if _is_valid_js_path_hint(m):
                raw_refs.append(m)

    if is_json:
        try:
            parsed_json = json.loads(body)
            _extract_json_urls(parsed_json, raw_refs)
        except Exception:
            pass

    if is_xml:
        for loc in SITEMAP_LOC_RE.findall(body):
            raw_refs.append(loc)

    # Always pick up explicit in-scope absolute URLs anywhere in textual responses
    for abs_url in ABS_URL_RE.findall(body):
        cleaned = abs_url.rstrip(".,;:)'\"")
        raw_refs.append(cleaned)

    urls: list[str] = []
    scripts: list[str] = []
    seen_u: set[str] = set()
    seen_s: set[str] = set()

    for ref in script_refs:
        canon = canonicalize_url(ref, base_url=base_url)
        if canon and scope_guard.is_url_in_scope(canon) and canon not in seen_s:
            seen_s.add(canon)
            scripts.append(canon)

    for ref in raw_refs:
        canon = canonicalize_url(ref, base_url=base_url)
        if not canon or not scope_guard.is_url_in_scope(canon):
            continue
        if is_javascript_url(canon):
            if canon not in seen_s:
                seen_s.add(canon)
                scripts.append(canon)
            continue
        if is_skippable_static_url(canon):
            continue
        if canon not in seen_u:
            seen_u.add(canon)
            urls.append(canon)

    return {"urls": urls, "scripts": scripts, "forms": form_candidates}


def parse_robots_txt(base_url: str, body: str, scope_guard: ScopeGuard) -> list[str]:
    """Extract concrete Allow/Disallow/Sitemap URLs from robots.txt."""
    discovered: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        directive, val = line.split(":", 1)
        directive = directive.strip().lower()
        val = val.strip()
        if not val:
            continue
        if directive in {"allow", "disallow"}:
            cleaned = val.split("*", 1)[0].rstrip("$")
            if not cleaned or cleaned == "/":
                continue
            canon = canonicalize_url(cleaned, base_url=base_url)
            if canon and scope_guard.is_url_in_scope(canon) and not is_skippable_static_url(canon):
                discovered.append(canon)
        elif directive == "sitemap":
            canon = canonicalize_url(val, base_url=base_url)
            if canon and scope_guard.is_url_in_scope(canon):
                discovered.append(canon)
    return discovered


def run_passive_checks(
    scope_guard: ScopeGuard,
    redactor: LogRedactor,
    source_tool: str,
    url: str,
    status_code: int,
    headers: dict[str, str],
    raw_set_cookies: list[str],
    body: str,
    is_primary_target: bool,
    header_check_count: list[int],
    findings: list[dict[str, Any]],
) -> None:
    """Run passive security header, cookie, CORS, open redirect, and disclosure checks."""
    content_type = headers.get("content-type", "").lower()
    is_html_or_root = is_primary_target or "text/html" in content_type

    if is_html_or_root and header_check_count[0] < 15:
        header_check_count[0] += 1
        checks = [
            ("content-security-policy", "Missing Content-Security-Policy Header", "MEDIUM", "Define a strict Content-Security-Policy header to mitigate XSS and data injection."),
            ("x-frame-options", "Missing Anti-clickjacking Header (X-Frame-Options)", "LOW", "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors)."),
            ("x-content-type-options", "X-Content-Type-Options Header Missing", "LOW", "Set X-Content-Type-Options: nosniff."),
        ]
        if url.lower().startswith("https://"):
            checks.append(
                ("strict-transport-security", "Missing Strict-Transport-Security (HSTS) Header", "MEDIUM", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.")
            )
        for header_name, title, severity, remediation in checks:
            if header_name not in headers:
                findings.append(
                    {
                        "source_tool": source_tool,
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

    for cookie_hdr in raw_set_cookies:
        cookie_name = cookie_hdr.split("=", 1)[0].strip() or "cookie"
        lower_c = cookie_hdr.lower()
        if "httponly" not in lower_c:
            findings.append(
                {
                    "source_tool": source_tool,
                    "category": "Session Management",
                    "severity": "LOW",
                    "title": f"Cookie Without HttpOnly Flag ({cookie_name})",
                    "endpoint": url,
                    "parameter": cookie_name,
                    "description": f"Set-Cookie for '{cookie_name}' on {url} is missing the HttpOnly attribute.",
                    "remediation": "Set the HttpOnly flag on sensitive session cookies so client-side scripts cannot read them.",
                    "evidence": {"cookie": cookie_name},
                    "raw_tool_output": "Passive check: missing HttpOnly attribute",
                }
            )
        if url.lower().startswith("https://") and "secure" not in lower_c:
            findings.append(
                {
                    "source_tool": source_tool,
                    "category": "Session Management",
                    "severity": "LOW",
                    "title": f"Cookie Without Secure Flag ({cookie_name})",
                    "endpoint": url,
                    "parameter": cookie_name,
                    "description": f"Set-Cookie for '{cookie_name}' over HTTPS on {url} is missing the Secure attribute.",
                    "remediation": "Add the Secure attribute to all cookies served over HTTPS.",
                    "evidence": {"cookie": cookie_name},
                    "raw_tool_output": "Passive check: missing Secure attribute",
                }
            )

    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            {
                "source_tool": source_tool,
                "category": "CORS Misconfiguration",
                "severity": "HIGH",
                "title": "Wildcard CORS With Credentials Enabled",
                "endpoint": url,
                "parameter": "Access-Control-Allow-Origin",
                "description": f"{url} sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                "evidence": {"acao": acao, "acac": acac},
                "raw_tool_output": f"ACAO={acao}; ACAC={acac}",
            }
        )

    if status_code in {301, 302, 303, 307, 308}:
        location = headers.get("location", "")
        parsed_loc = urlparse(location)
        if parsed_loc.netloc and not scope_guard.is_url_in_scope(location):
            q_params = dict(parse_qsl(urlparse(url).query))
            if any(k.lower() in REDIRECT_PARAM_NAMES for k in q_params):
                findings.append(
                    {
                        "source_tool": source_tool,
                        "category": "Open Redirect",
                        "severity": "MEDIUM",
                        "title": "Potential Open Redirect via Query Parameter",
                        "endpoint": url,
                        "parameter": next((k for k in q_params if k.lower() in REDIRECT_PARAM_NAMES), None),
                        "description": f"{url} redirects externally to '{location}' based on redirect query parameters.",
                        "remediation": "Validate redirect destinations against an explicit allowlist of relative paths or trusted domains.",
                        "evidence": {"location": location},
                        "raw_tool_output": f"HTTP {status_code} Location: {location}",
                    }
                )

    if body:
        sample = body[:100_000]
        for pat in SQL_ERROR_PATTERNS:
            m = pat.search(sample)
            if m:
                findings.append(
                    {
                        "source_tool": source_tool,
                        "category": "Information Disclosure",
                        "severity": "HIGH",
                        "title": "Database Error Message Disclosure",
                        "endpoint": url,
                        "parameter": None,
                        "description": f"Response from {url} contains database error output that may aid SQL injection.",
                        "remediation": "Handle database exceptions gracefully and never return raw SQL error details to clients.",
                        "evidence": {"matched": m.group(0)[:120]},
                        "raw_tool_output": m.group(0)[:300],
                    }
                )
                break

        for pat in STACK_TRACE_PATTERNS:
            m = pat.search(sample)
            if m:
                findings.append(
                    {
                        "source_tool": source_tool,
                        "category": "Information Disclosure",
                        "severity": "MEDIUM",
                        "title": "Application Stack Trace Disclosure",
                        "endpoint": url,
                        "parameter": None,
                        "description": f"Response from {url} exposes an internal stack trace or runtime error.",
                        "remediation": "Disable debug/verbose error responses in production and log traces server-side only.",
                        "evidence": {"matched": m.group(0)[:120]},
                        "raw_tool_output": m.group(0)[:300],
                    }
                )
                break

        for pat in SECRET_LEAK_PATTERNS:
            m = pat.search(sample)
            if m:
                findings.append(
                    {
                        "source_tool": source_tool,
                        "category": "Sensitive Data Exposure",
                        "severity": "CRITICAL",
                        "title": "Exposed Private Key or Cloud Credential",
                        "endpoint": url,
                        "parameter": None,
                        "description": f"Response from {url} appears to expose sensitive key material.",
                        "remediation": "Immediately revoke exposed credentials and remove secrets from web-accessible responses.",
                        "evidence": {"pattern": pat.pattern[:60]},
                        "raw_tool_output": redactor.redact_text(m.group(0)[:120]),
                    }
                )
                break

        if "<title>index of /" in sample.lower() or "directory listing for /" in sample.lower():
            findings.append(
                {
                    "source_tool": source_tool,
                    "category": "Security Misconfiguration",
                    "severity": "MEDIUM",
                    "title": "Directory Listing Enabled",
                    "endpoint": url,
                    "parameter": None,
                    "description": f"Directory indexing appears enabled at {url}.",
                    "remediation": "Disable auto-index / directory listing on web servers.",
                    "evidence": {"url": url},
                    "raw_tool_output": "Passive check: directory index detected",
                }
            )


class DeepCrawler:
    """Concurrent, unbounded-depth (bounded by max_pages) recursive HTTP crawler & passive checker."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        redactor: LogRedactor,
        log_sink: LogSink | None = None,
        source_tool: str = "zap",
        max_cpu_percent: int | None = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.redactor = redactor
        self.log_sink = log_sink
        self.source_tool = source_tool
        pct = max_cpu_percent if max_cpu_percent is not None else get_settings().AISEC_MAX_CPU_PERCENT
        self.cpu_governor = CpuGovernor(max_cpu_percent=pct)

    async def _log(self, level: str, msg: str) -> None:
        if self.log_sink:
            await self.log_sink(level, self.source_tool, self.redactor.redact_text(msg))

    def _run_passive_checks(
        self,
        url: str,
        status_code: int,
        headers: dict[str, str],
        raw_set_cookies: list[str],
        body: str,
        is_primary_target: bool,
        header_check_count: list[int],
        findings: list[dict[str, Any]],
    ) -> None:
        run_passive_checks(
            scope_guard=self.scope_guard,
            redactor=self.redactor,
            source_tool=self.source_tool,
            url=url,
            status_code=status_code,
            headers=headers,
            raw_set_cookies=raw_set_cookies,
            body=body,
            is_primary_target=is_primary_target,
            header_check_count=header_check_count,
            findings=findings,
        )

    async def crawl(
        self,
        seed_urls: list[str] | None = None,
        auth_headers: dict[str, str] | None = None,
        max_pages: int = 500,
        max_depth: int = 0,
        concurrency: int = 8,
        enable_active_probes: bool = False,
        extra_tags: list[str] | None = None,
    ) -> RunnerResult:
        """Recursively crawl all reachable in-scope URLs, scripts, forms, sitemaps, and redirects."""
        result = RunnerResult(source_tool=self.source_tool)
        safe_max_pages = max(1, min(int(max_pages), 5000))
        safe_max_depth = max(0, int(max_depth))
        safe_conc = max(1, min(int(concurrency), 20))
        base_tags = list(extra_tags or ["http_discovery"])

        queue: deque[tuple[str, int, bool]] = deque()
        queued: set[str] = set()
        visited: set[str] = set()
        script_queue: deque[str] = deque()
        queued_scripts: set[str] = set()
        visited_scripts: set[str] = set()
        seen_form_keys: set[tuple[str, str]] = set()
        header_check_count = [0]

        def enqueue_url(raw: str, depth: int, speculative: bool = False) -> None:
            if safe_max_depth > 0 and depth > safe_max_depth:
                return
            canon = canonicalize_url(raw)
            if not canon or not self.scope_guard.is_url_in_scope(canon):
                return
            if is_javascript_url(canon):
                enqueue_script(canon)
                return
            if is_skippable_static_url(canon):
                return
            if canon in visited or canon in queued:
                return
            queued.add(canon)
            queue.append((canon, depth, speculative))

        def enqueue_script(raw: str) -> None:
            canon = canonicalize_url(raw)
            if not canon or not self.scope_guard.is_url_in_scope(canon):
                return
            if canon in visited_scripts or canon in queued_scripts:
                return
            queued_scripts.add(canon)
            script_queue.append(canon)

        initial_seeds = seed_urls or [self.scope_guard.target_url]
        for s in initial_seeds:
            enqueue_url(s, depth=0, speculative=False)

        # Auto-seed origin /robots.txt and /sitemap.xml (marked speculative so 404s don't pollute endpoints)
        origin_parsed = urlparse(self.scope_guard.target_url)
        origin_root = f"{origin_parsed.scheme}://{origin_parsed.netloc}"
        enqueue_url(f"{origin_root}/robots.txt", depth=0, speculative=True)
        enqueue_url(f"{origin_root}/sitemap.xml", depth=0, speculative=True)

        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=False,
            headers=auth_headers or {},
        ) as client:

            async def fetch_page(url: str, depth: int, speculative: bool) -> None:
                try:
                    await self.scope_guard.throttle()
                    t0 = time.perf_counter()
                    resp = await fetch_capped(client, url)
                    latency_ms = int((time.perf_counter() - t0) * 1000)

                    # Do not clutter report with speculative /robots.txt or /sitemap.xml 404s
                    if speculative and resp.status_code >= 400:
                        return

                    headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                    raw_set_cookies = resp.headers.get_list("set-cookie")
                    content_type = headers_dict.get("content-type", "").lower()
                    is_binary_ct = any(
                        bt in content_type
                        for bt in ("octet-stream", "wasm", "pdf", "zip", "gzip", "image/", "audio/", "video/", "font/")
                    )
                    is_text_ct = any(
                        tt in content_type for tt in ("text/", "json", "xml", "javascript", "xhtml", "urlencoded")
                    )
                    body_text = ""
                    if not is_binary_ct and (is_text_ct or (not content_type and b"\x00" not in resp.content[:1024])):
                        body_text = resp.text.replace("\x00", "")

                    result.endpoints.append(
                        self.redactor.redact_obj(
                            {
                                "source_tool": self.source_tool,
                                "method": "GET",
                                "url": url,
                                "status_code": resp.status_code,
                                "latency_ms": latency_ms,
                                "request_headers": dict(auth_headers or {}),
                                "request_body": "",
                                "response_headers": headers_dict,
                                "response_snippet": body_text[:800],
                                "tags": list(dict.fromkeys([*base_tags, f"depth_{depth}"])),
                            }
                        )
                    )

                    is_primary = url == canonicalize_url(self.scope_guard.target_url)
                    self._run_passive_checks(
                        url=url,
                        status_code=resp.status_code,
                        headers=headers_dict,
                        raw_set_cookies=raw_set_cookies,
                        body=body_text,
                        is_primary_target=is_primary,
                        header_check_count=header_check_count,
                        findings=result.findings,
                    )

                    # Follow in-scope redirects into crawl queue
                    resolved_redirect: str | None = None
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        loc = headers_dict.get("location")
                        if loc:
                            resolved_redirect = canonicalize_url(loc, base_url=url)
                            if resolved_redirect:
                                enqueue_url(resolved_redirect, depth=depth + 1, speculative=False)

                    ct_short = content_type.split(";")[0].strip() or "unknown"
                    redirect_note = f" -> {resolved_redirect}" if resolved_redirect else ""
                    await self._log(
                        "INFO",
                        f"[HTTP] depth={depth} GET {resp.status_code} {url} ({latency_ms}ms, {ct_short}){redirect_note}",
                    )

                    # Parse robots.txt directives if fetched
                    if urlparse(url).path.lower().endswith("/robots.txt") and resp.status_code < 400:
                        for r_url in parse_robots_txt(url, body_text, self.scope_guard):
                            enqueue_url(r_url, depth=depth + 1, speculative=False)

                    # Extract links, scripts, forms, JSON/XML/JS routes
                    if body_text:
                        extracted = extract_discovered_targets(url, body_text, content_type, self.scope_guard)
                        for next_url in extracted["urls"]:
                            enqueue_url(next_url, depth=depth + 1, speculative=False)
                        for script_url in extracted["scripts"]:
                            enqueue_script(script_url)
                        for form_ep in extracted["forms"]:
                            fkey = (form_ep["method"], form_ep["url"])
                            if fkey not in seen_form_keys:
                                seen_form_keys.add(fkey)
                                result.endpoints.append(self.redactor.redact_obj(form_ep))
                                await self._log("INFO", f"[FORM] {form_ep['method']} {form_ep['url']} discovered on {url}")
                except Exception as exc:
                    if not speculative:
                        result.errors.append(f"Discovery failed on {url}: {exc}")
                        await self._log("WARN", f"Discovery failed on {url}: {exc}")

            async def fetch_script(script_url: str) -> None:
                try:
                    await self.scope_guard.throttle()
                    resp = await fetch_capped(client, script_url)
                    if resp.status_code >= 400:
                        return
                    content_type = resp.headers.get("content-type", "application/javascript")
                    extracted = extract_discovered_targets(script_url, resp.text[:400_000], content_type, self.scope_guard)
                    await self._log("INFO", f"[SCRIPT] GET {resp.status_code} {script_url} (routes={len(extracted['urls'])})")
                    for next_url in extracted["urls"]:
                        enqueue_url(next_url, depth=1, speculative=False)
                    for nested_script in extracted["scripts"]:
                        enqueue_script(nested_script)
                except Exception:
                    pass

            # Interleave page BFS and JS bundle route extraction until nothing new remains
            max_scripts = 120
            while (queue and len(visited) < safe_max_pages) or (script_queue and len(visited_scripts) < max_scripts and len(visited) < safe_max_pages):
                batch_pages: list[tuple[str, int, bool]] = []
                while queue and len(visited) < safe_max_pages and len(batch_pages) < safe_conc:
                    item = queue.popleft()
                    u, d, spec = item
                    if u in visited:
                        continue
                    visited.add(u)
                    batch_pages.append(item)

                if batch_pages:
                    await self.cpu_governor.pace()
                    await asyncio.gather(*(fetch_page(u, d, spec) for u, d, spec in batch_pages))

                batch_scripts: list[str] = []
                while script_queue and len(visited_scripts) < max_scripts and len(batch_scripts) < safe_conc:
                    su = script_queue.popleft()
                    if su in visited_scripts:
                        continue
                    visited_scripts.add(su)
                    batch_scripts.append(su)

                if batch_scripts:
                    await asyncio.gather(*(fetch_script(su) for su in batch_scripts))

            if enable_active_probes:
                await self._run_lightweight_active_probes(client, result)

        await self._log(
            "INFO",
            f"Deep crawl finished: visited {len(visited)} page(s) and {len(visited_scripts)} script(s), recorded {len(result.endpoints)} endpoint(s).",
        )
        return result

    async def _run_lightweight_active_probes(self, client: httpx.AsyncClient, result: RunnerResult) -> None:
        """Run safe reflected-input probes on all discovered parameterized GET endpoints."""
        probe_token = "aisecProbe7x9"
        probe_payload = f"<{probe_token}>"
        probed_urls: set[str] = set()
        tasks = []

        for ep in result.endpoints:
            if ep.get("method", "GET").upper() != "GET":
                continue
            url = ep.get("url", "")
            parsed = urlparse(url)
            params = parse_qsl(parsed.query, keep_blank_values=True)
            if not params or url in probed_urls or not self.scope_guard.is_url_in_scope(url):
                continue
            probed_urls.add(url)
            if len(probed_urls) > 80:
                break

            for param_name, _ in params[:5]:
                mutated = [(k, probe_payload if k == param_name else v) for k, v in params]
                mutated_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(mutated), ""))
                tasks.append((url, param_name, mutated_url))

        async def check_reflection(orig_url: str, param_name: str, test_url: str) -> None:
            try:
                await self.scope_guard.throttle()
                resp = await fetch_capped(client, test_url)
                ct = resp.headers.get("content-type", "").lower()
                if "html" in ct and probe_payload in resp.text:
                    await self._log("WARN", f"[PROBE] GET {resp.status_code} {test_url} -> reflected param '{param_name}'")
                    result.findings.append(
                        self.redactor.redact_obj(
                            {
                                "source_tool": self.source_tool,
                                "category": "Cross-Site Scripting (Reflected)",
                                "severity": "HIGH",
                                "title": f"Unencoded HTML Reflection in '{param_name}'",
                                "endpoint": orig_url,
                                "parameter": param_name,
                                "description": f"Query parameter '{param_name}' on {orig_url} reflects angle-bracket input unencoded in an HTML response.",
                                "remediation": "Contextually HTML-encode untrusted input before rendering and enforce a strict Content-Security-Policy.",
                                "evidence": {"parameter": param_name, "probe": probe_payload},
                                "raw_tool_output": f"Reflected unencoded marker {probe_payload} at {test_url}",
                            }
                        )
                    )
                else:
                    await self._log("INFO", f"[PROBE] GET {resp.status_code} {test_url} (param={param_name})")
            except Exception:
                pass

        for idx in range(0, len(tasks), 8):
            await self.cpu_governor.pace()
            chunk = tasks[idx : idx + 8]
            await asyncio.gather(*(check_reflection(u, p, tu) for u, p, tu in chunk))
