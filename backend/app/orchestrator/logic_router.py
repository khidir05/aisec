"""LogicRouter: automatically classifies endpoints for sqlmap, Crucial Key pause, and k6 targets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.core.scope_guard import ScopeGuard

STATIC_EXTENSIONS = {
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".webmanifest",
    ".manifest",
    ".wasm",
}

INFRA_TELEMETRY_PREFIXES = ("/cdn-cgi/",)

DATA_PATH_HINTS = ("/api/", "/rest/", "/search", "/list", "/items", "/products", "/users", "/records", "/query", "/data")
AUTH_PATH_HINTS = ("/login", "/signin", "/auth", "/oauth", "/sso", "/session", "/token")
PASSWORD_FORM_RE = re.compile(r'<input[^>]+type=["\']password["\']', re.IGNORECASE)
ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[a-z]+_\d+)$", re.IGNORECASE)


@dataclass
class EndpointCandidate:
    method: str
    url: str
    status_code: int = 200
    latency_ms: int = 0
    source_tool: str = "zap"
    request_headers: dict[str, Any] = field(default_factory=dict)
    request_body: str = ""
    response_headers: dict[str, Any] = field(default_factory=dict)
    response_snippet: str = ""
    tags: list[str] = field(default_factory=list)


class LogicRouter:
    """Applies deterministic routing rules over Phase 1 discovered traffic."""

    def __init__(self, scope_guard: ScopeGuard) -> None:
        self.scope_guard = scope_guard

    @staticmethod
    def is_static_asset(url: str) -> bool:
        path = urlparse(url).path.lower()
        return any(path.endswith(ext) for ext in STATIC_EXTENSIONS)

    def is_get_data_candidate(self, endpoint: EndpointCandidate) -> bool:
        """Identify GET/POST/PUT/PATCH/DELETE data endpoints (query, body, JSON, or ID path) suitable for injection."""
        if not self.scope_guard.is_url_in_scope(endpoint.url):
            return False
        if self.is_static_asset(endpoint.url):
            return False

        parsed = urlparse(endpoint.url)
        query_params = parse_qs(parsed.query, keep_blank_values=True)
        method = endpoint.method.upper()
        path_lower = parsed.path.lower()
        if any(path_lower.startswith(prefix) for prefix in INFRA_TELEMETRY_PREFIXES):
            return False
        segments = [seg for seg in parsed.path.split("/") if seg]
        has_id_segment = len(segments) >= 2 and bool(ID_SEGMENT_RE.match(segments[-1]))

        if query_params and method in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            return True

        if method == "GET":
            content_type = str(endpoint.response_headers.get("content-type", "")).lower()
            if any(hint in path_lower for hint in DATA_PATH_HINTS) and (
                "application/json" in content_type or has_id_segment
            ):
                return True
            if has_id_segment:
                return True

        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            body_stripped = (endpoint.request_body or "").strip()
            if "=" in body_stripped or body_stripped.startswith("{") or body_stripped.startswith("["):
                return True
            if has_id_segment or any(hint in path_lower for hint in DATA_PATH_HINTS):
                return True

        return False

    def detect_auth_requirement(self, endpoints: list[EndpointCandidate]) -> tuple[bool, dict[str, Any]]:
        """Detect whether Phase 2 requires user-supplied Crucial Keys (401/403/login wall)."""
        triggers: list[dict[str, Any]] = []
        suggested_fields: set[str] = set()

        for ep in endpoints:
            if not self.scope_guard.is_url_in_scope(ep.url):
                continue

            reasons: list[str] = []
            headers_lower = {str(k).lower(): str(v) for k, v in ep.response_headers.items()}
            location = headers_lower.get("location", "").lower()
            www_auth = headers_lower.get("www-authenticate", "")
            path_lower = urlparse(ep.url).path.lower()

            if ep.status_code == 401:
                reasons.append("HTTP 401 Unauthorized")
                suggested_fields.update(["bearer_token", "username", "password"])
            elif ep.status_code == 403:
                reasons.append("HTTP 403 Forbidden")
                suggested_fields.update(["bearer_token", "cookie"])

            if ep.status_code in {301, 302, 303, 307, 308} and any(h in location for h in AUTH_PATH_HINTS):
                reasons.append(f"Redirect to auth endpoint ({location})")
                suggested_fields.update(["username", "password", "cookie"])

            if www_auth:
                reasons.append(f"WWW-Authenticate challenge ({www_auth.split()[0]})")
                suggested_fields.add("bearer_token")

            if PASSWORD_FORM_RE.search(ep.response_snippet or "") or any(h in path_lower for h in AUTH_PATH_HINTS):
                if ep.status_code < 400:
                    reasons.append("Login form / authentication endpoint detected")
                    suggested_fields.update(["username", "password"])

            if reasons:
                if "auth_wall" not in ep.tags:
                    ep.tags.append("auth_wall")
                triggers.append({"method": ep.method, "url": ep.url, "status_code": ep.status_code, "reasons": reasons})

        if not triggers:
            return False, {}

        return True, {
            "reason": "Authentication or restricted access detected during Phase 1 discovery.",
            "suggested_fields": sorted(suggested_fields),
            "trigger_endpoints": triggers[:10],
        }

    def classify_endpoints(
        self,
        endpoints: list[EndpointCandidate],
        max_sqlmap_targets: int = 50,
        max_k6_targets: int = 5,
    ) -> dict[str, Any]:
        """Tag endpoints and select sqlmap & k6 targets."""
        sqlmap_targets: list[EndpointCandidate] = []
        seen_sqlmap: set[str] = set()

        for ep in endpoints:
            if self.is_get_data_candidate(ep):
                if "get_data" not in ep.tags:
                    ep.tags.append("get_data")
                if "sqlmap_candidate" not in ep.tags:
                    ep.tags.append("sqlmap_candidate")
                key = f"{ep.method.upper()} {ep.url}"
                if key not in seen_sqlmap:
                    seen_sqlmap.add(key)
                    sqlmap_targets.append(ep)

        needs_key, prompt_context = self.detect_auth_requirement(endpoints)
        k6_targets = self.select_k6_targets(endpoints, limit=max_k6_targets)

        return {
            "sqlmap_targets": sqlmap_targets[: max(1, max_sqlmap_targets)],
            "k6_targets": k6_targets,
            "needs_crucial_key": needs_key,
            "crucial_key_prompt": prompt_context,
        }

    def select_k6_targets(self, endpoints: list[EndpointCandidate], limit: int = 5) -> list[EndpointCandidate]:
        """Select up to `limit` high-value application/API endpoints for load testing (excluding metadata/static paths)."""
        skip_paths = {"/robots.txt", "/sitemap.xml", "/favicon.ico", "/manifest.webmanifest"}
        ranked: list[tuple[int, EndpointCandidate]] = []
        seen_urls: set[str] = set()

        for ep in endpoints:
            if not self.scope_guard.is_url_in_scope(ep.url) or self.is_static_asset(ep.url):
                continue
            if ep.method.upper() != "GET":
                continue
            parsed = urlparse(ep.url)
            path_lower = parsed.path.lower()
            if path_lower in skip_paths or path_lower.startswith("/.well-known/") or path_lower.startswith(INFRA_TELEMETRY_PREFIXES):
                continue
            if ep.url in seen_urls:
                continue
            if "get_data" in ep.tags or ep.status_code < 400:
                seen_urls.add(ep.url)
                priority = 0 if "get_data" in ep.tags else (1 if ep.status_code == 200 else 2)
                ranked.append((priority, ep))

        ranked.sort(key=lambda item: item[0])
        selected = [ep for _, ep in ranked[: max(1, limit)]]

        if not selected:
            selected.append(EndpointCandidate(method="GET", url=self.scope_guard.target_url, status_code=200))

        return selected
