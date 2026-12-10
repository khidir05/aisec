"""Target scope validation and safety rate/aggressiveness guardrails."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from app.core.config import get_settings


class ScopeViolationError(ValueError):
    """Raised when a URL or scan parameter violates configured authorization scope."""


def normalize_target_url(target_url: str) -> str:
    parsed = urlparse(target_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ScopeViolationError("Target URL must start with http:// or https://")
    if not parsed.netloc:
        raise ScopeViolationError("Target URL must include a valid host")
    return parsed.geturl().rstrip("/")


def is_private_or_loopback(hostname: str) -> bool:
    if hostname in {"localhost", "host.docker.internal", "juice-shop"}:
        return True
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


class ScopeGuard:
    """Enforces authorized target scope and clamps execution limits."""

    def __init__(
        self,
        target_url: str,
        allowed_scopes: list[str] | None = None,
        authorization_confirmed: bool = False,
    ) -> None:
        settings = get_settings()
        self.target_url = normalize_target_url(target_url)
        parsed = urlparse(self.target_url)
        self.target_host = parsed.hostname or ""
        self.target_netloc = parsed.netloc.lower()

        if not authorization_confirmed:
            raise ScopeViolationError("Testing requires explicit authorization confirmation for the target scope.")

        if not settings.AISEC_ALLOW_PRIVATE_TARGETS and is_private_or_loopback(self.target_host):
            raise ScopeViolationError("Private/loopback targets are disabled by server policy.")

        # Default scope is the exact target host/netloc if user leaves allowed_scopes empty
        raw_scopes = [s.strip().lower() for s in (allowed_scopes or []) if s.strip()]
        self.allowed_scopes = raw_scopes or [self.target_netloc]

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
    def clamp_k6_steps(steps: int) -> int:
        return max(1, min(int(steps or 1), 50))

    @staticmethod
    def clamp_sqlmap_params(risk: int, level: int) -> tuple[int, int]:
        settings = get_settings()
        safe_risk = max(1, min(risk, settings.AISEC_MAX_SQLMAP_RISK))
        safe_level = max(1, min(level, settings.AISEC_MAX_SQLMAP_LEVEL))
        return safe_risk, safe_level
