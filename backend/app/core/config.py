"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "aisec"
    ENVIRONMENT: str = "development"

    # Database & Broker
    DATABASE_URL: str = "sqlite+aiosqlite:///./aisec_local.db"
    REDIS_URL: str = "redis://localhost:6379/0"

    # Security & Encryption
    AISEC_ENCRYPTION_KEY: str = ""
    AISEC_ADMIN_TOKEN: str = ""  # API/dashboard access token; generated and persisted when empty
    AISEC_ALLOW_UNAUTHENTICATED: bool = False  # Explicit opt-out: open dashboard when no token is set
    AISEC_RUNNER_TOKEN: str = "aisec_internal_runner_token_change_me"
    AISEC_EPHEMERAL_TTL_SECONDS: int = 1800

    # Scope & Safety Guardrails
    AISEC_ALLOW_PRIVATE_TARGETS: bool = True
    AISEC_MAX_CPU_PERCENT: int = 90
    AISEC_GPU_MODE: str = "auto"  # "auto" | "gpu" | "cpu"
    AISEC_BROWSER_VIEW_MODE: str = "off"  # "off" | "screencast" | "novnc"
    AISEC_ENABLE_WEB_TERMINAL: bool = False  # Also requires an admin token
    AISEC_MAX_RATE_LIMIT_RPS: int = 100  # Ceiling for a scan's rate_limit_rps
    AISEC_MAX_K6_VUS: int = 2000
    AISEC_MAX_K6_DURATION_SECONDS: int = 600
    AISEC_MAX_SQLMAP_RISK: int = 1
    AISEC_MAX_SQLMAP_LEVEL: int = 1

    # Engines (Uncommon 174xx ports to prevent conflicts)
    ZAP_API_URL: str = "http://zap:17480"
    ZAP_API_KEY: str = "aisec_zap_api_key"
    RUNNER_MODE: str = "remote"  # "remote" | "local" | "mock"
    RUNNER_SERVICE_URL: str = "http://runners:17490"
    PROXY_CONTROL_URL: str = "http://proxy:17489"
    AISEC_PROXY_PORT: int = 17488

    # Optional Burp Suite Pro REST API
    BURP_API_URL: str = ""
    BURP_API_KEY: str = ""

    # Default AI Endpoint Configuration
    AI_DEFAULT_BASE_URL: str = "http://host.docker.internal:11434/v1"
    AI_DEFAULT_API_KEY: str = ""
    AI_DEFAULT_MODEL: str = "llama3.1"

    # CORS
    CORS_ORIGINS: str = "http://localhost:17400,http://127.0.0.1:17400"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
