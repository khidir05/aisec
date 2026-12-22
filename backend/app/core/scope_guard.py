"""Target scope validation and safety rate/aggressiveness guardrails."""

from __future__ import annotations

import ipaddress
import socket
import time
from urllib.parse import urlparse

from app.core.config import get_settings
from app.core.rate_limiter import RateLimiter

PRIVATE_HOSTNAMES = {"localhost", "host.docker.internal", "juice-shop"}
METADATA_HOSTNAMES = {"metadata", "metadata.google.internal"}
# Cloud metadata endpoints outside the link-local ranges (Alibaba, Azure wire server, AWS IPv6).
METADATA_ADDRESSES = {ipaddress.ip_address(a) for a in ("100.100.100.200", "168.63.129.16", "fd00:ec2::254")}
_RESOLVE_TTL_SECONDS = 30.0
_resolve_cache: dict[str, tuple[float, list]] = {}


class ScopeViolationError(ValueError):
    """Raised when a URL or scan parameter violates configured authorization scope."""


def normalize_target_url(target_url: str) -> str:
    parsed = urlparse(target_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ScopeViolationError("Target URL must start with http:// or https://")
    if not parsed.netloc:
        raise ScopeViolationError("Target URL must include a valid host")
    return parsed.geturl().rstrip("/")


def resolve_host(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return every address a host name or IP literal (including decimal/hex forms) points to."""
    host = hostname.strip("[]").rstrip(".").lower()
    if not host:
        return []
    cached = _resolve_cache.get(host)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    try:
        raw = [info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        raw = []
    addresses = []
    for value in raw:
        ip = ipaddress.ip_address(value.split("%")[0])
        addresses.append(getattr(ip, "ipv4_mapped", None) or ip)
    if addresses:
        _resolve_cache[host] = (time.monotonic() + _RESOLVE_TTL_SECONDS, addresses)
    return addresses


def is_blocked_address(hostname: str) -> bool:
    """Link-local and cloud metadata targets, blocked regardless of configuration."""
    if hostname.rstrip(".").lower() in METADATA_HOSTNAMES:
        return True
    return any(ip.is_link_local or ip in METADATA_ADDRESSES for ip in resolve_host(hostname))


def is_private_or_loopback(hostname: str) -> bool:
    if hostname in PRIVATE_HOSTNAMES:
        return True
    return any(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified for ip in resolve_host(hostname))


def target_violation(hostname: str) -> str | None:
    """Why server policy forbids sending requests to this host, or None when it is allowed."""
    if is_blocked_address(hostname):
        return "Link-local and cloud metadata addresses are always blocked."
    if not get_settings().AISEC_ALLOW_PRIVATE_TARGETS:
        if is_private_or_loopback(hostname):
            return "Private/loopback targets are disabled by server policy."
        if not resolve_host(hostname):
            return "Target host could not be resolved; refusing while private targets are disabled."
    return None


def _scope_host(scope: str) -> str:
    return urlparse(scope if "://" in scope else f"//{scope}").hostname or ""


class ScopeGuard:
    """Enforces authorized target scope and clamps execution limits."""

    def __init__(
        self,
        target_url: str,
        allowed_scopes: list[str] | None = None,
        authorization_confirmed: bool = False,
        rate_limit_rps: int | None = None,
    ) -> None:
        self.rate_limiter = RateLimiter(self.clamp_rate_limit(rate_limit_rps)) if rate_limit_rps else None
        self.target_url = normalize_target_url(target_url)
        parsed = urlparse(self.target_url)
        self.target_host = parsed.hostname or ""
        self.target_netloc = parsed.netloc.lower()

        if not authorization_confirmed:
            raise ScopeViolationError("Testing requires explicit authorization confirmation for the target scope.")

        violation = target_violation(self.target_host)
        if violation:
            raise ScopeViolationError(violation)

        # Default scope is the exact target host/netloc if user leaves allowed_scopes empty
        raw_scopes = [s.strip().lower() for s in (allowed_scopes or []) if s.strip()]
        self.allowed_scopes = raw_scopes or [self.target_netloc]
        if any(is_blocked_address(_scope_host(s)) for s in self.allowed_scopes if not s.startswith("*.")):
            raise ScopeViolationError("Link-local and cloud metadata addresses are always blocked.")

    async def throttle(self) -> None:
        """Wait for this scan's next request slot. Call before every request sent to the target."""
        if self.rate_limiter:
            await self.rate_limiter.acquire()

    def is_url_in_scope(self, candidate_url: str) -> bool:
        try:
            parsed = urlparse(candidate_url)
        except Exception:
            return False
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False

        netloc = parsed.netloc.lower()
        hostname = (parsed.hostname or "").lower()
        full_lower = candidate_url.lower()

        return self._matches_scope(netloc, hostname, full_lower) and not is_blocked_address(hostname)

    def _matches_scope(self, netloc: str, hostname: str, full_lower: str) -> bool:
        for scope in self.allowed_scopes:
            if scope.startswith("http://") or scope.startswith("https://"):
                base = scope.rstrip("/")
                if (
                    full_lower == base
                    or full_lower.startswith(f"{base}/")
                    or full_lower.startswith(f"{base}?")
                    or full_lower.startswith(f"{base}#")
                ):
                    return True
            elif scope.startswith("*."):
                suffix = scope[1:]
                if hostname.endswith(suffix) or hostname == scope[2:]:
                    return True
            else:
                if netloc == scope or hostname == scope:
                    return True
        return False

    @staticmethod
    def clamp_k6_params(vus: int, duration_seconds: int) -> tuple[int, int]:
        settings = get_settings()
        safe_vus = max(1, min(vus, settings.AISEC_MAX_K6_VUS))
        safe_duration = max(5, min(duration_seconds, settings.AISEC_MAX_K6_DURATION_SECONDS))
        return safe_vus, safe_duration

    @staticmethod
    def clamp_rate_limit(rps: int) -> int:
        return max(1, min(int(rps), get_settings().AISEC_MAX_RATE_LIMIT_RPS))

    @staticmethod
    def clamp_k6_steps(steps: int) -> int:
        return max(1, min(int(steps or 1), 50))

    @staticmethod
    def clamp_sqlmap_params(risk: int, level: int) -> tuple[int, int]:
        settings = get_settings()
        safe_risk = max(1, min(risk, settings.AISEC_MAX_SQLMAP_RISK))
        safe_level = max(1, min(level, settings.AISEC_MAX_SQLMAP_LEVEL))
        return safe_risk, safe_level
