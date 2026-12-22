"""Pydantic schemas for Unified Finding/Report, Scan requests, Crucial Key, and AI Export."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class SecretMode(StrEnum):
    EPHEMERAL = "EPHEMERAL"
    PERSISTENT = "PERSISTENT"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ReportFormat(StrEnum):
    MARKDOWN = "markdown"
    PDF = "pdf"
    DOCX = "docx"


class AIConfigSchema(BaseModel):
    base_url: str = Field(default="http://host.docker.internal:11434/v1")
    api_key: str = Field(default="")
    model: str = Field(default="llama3.1")
    temperature: float = Field(default=0.2, ge=0.0, le=1.0)


class PretestReportConfigSchema(BaseModel):
    language: str = Field(default="en")  # "en" | "id"
    format: ReportFormat = Field(default=ReportFormat.MARKDOWN)
    sections: list[str] = Field(
        default_factory=lambda: [
            "executive_summary",
            "scope_and_methodology",
            "vulnerability_findings",
            "performance_metrics",
            "remediation_plan",
        ]
    )
    auto_export: bool = Field(default=False)
    ai: AIConfigSchema = Field(default_factory=AIConfigSchema)


class ScanParametersSchema(BaseModel):
    enable_zap: bool = True
    enable_ajax_spider: bool = True
    enable_proxy_capture: bool = True
    enable_sqlmap: bool = True
    enable_k6: bool = True
    enable_deep_crawl: bool = True
    enable_browser_crawl: bool = True
    crawl_max_depth: int = Field(default=0, ge=0, le=100)  # 0 = unlimited depth
    crawl_max_pages: int = Field(default=500, ge=10, le=5000)
    browser_max_pages: int = Field(default=200, ge=5, le=2000)
    crawl_concurrency: int = Field(default=8, ge=1, le=20)
    sqlmap_max_targets: int = Field(default=50, ge=1, le=200)
    rate_limit_rps: int = Field(default=10, ge=1)  # clamped to AISEC_MAX_RATE_LIMIT_RPS
    k6_vus: int = Field(default=15, ge=1, le=2000)
    k6_steps: int = Field(default=5, ge=1, le=50)
    k6_duration_seconds: int = Field(default=15, ge=5, le=600)
    sqlmap_risk: int = Field(default=1, ge=1, le=3)
    sqlmap_level: int = Field(default=1, ge=1, le=5)
    burp_import_har: str | None = None
    burp_import_xml: str | None = None


class StartScanRequest(BaseModel):
    project_name: str = Field(min_length=1, max_length=160)
    target_url: str = Field(min_length=4, max_length=512)
    allowed_scopes: list[str] = Field(default_factory=list)
    authorization_confirmed: bool = False
    default_secret_mode: SecretMode = SecretMode.EPHEMERAL
    reuse_credential_id: str | None = None
    scan_config: ScanParametersSchema = Field(default_factory=ScanParametersSchema)
    pretest_report_config: PretestReportConfigSchema = Field(default_factory=PretestReportConfigSchema)


class CrucialKeyPayload(BaseModel):
    username: str | None = None
    password: str | None = None
    bearer_token: str | None = None
    cookie: str | None = None
    custom_headers: dict[str, str] = Field(default_factory=dict)
    login_endpoint: str | None = None
    username_field: str = Field(default="username", max_length=64)
    password_field: str = Field(default="password", max_length=64)
    login_mode: str = Field(default="auto")  # auto | json | form | basic


class CrucialKeySubmitRequest(BaseModel):
    mode: SecretMode = SecretMode.EPHEMERAL
    label: str = Field(default="Session Crucial Key", max_length=120)
    skip: bool = False
    credentials: CrucialKeyPayload = Field(default_factory=CrucialKeyPayload)


class FindingSchema(BaseModel):
    id: str
    source_tool: str
    category: str
    severity: Severity
    title: str
    endpoint: str
    parameter: str | None = None
    description: str = ""
    remediation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    raw_tool_output: str = ""


class NetworkEventSchema(BaseModel):
    id: str
    source_tool: str
    method: str
    url: str
    status_code: int
    latency_ms: int
    request_headers: dict[str, Any] = Field(default_factory=dict)
    request_body: str = ""
    response_headers: dict[str, Any] = Field(default_factory=dict)
    response_snippet: str = ""
    tags: list[str] = Field(default_factory=list)


class TimingBreakdownSchema(BaseModel):
    avg: float = 0.0
    min: float = 0.0
    med: float = 0.0
    max: float = 0.0
    p90: float = 0.0
    p95: float = 0.0


class LoadStepMetricSchema(BaseModel):
    step: int
    total_steps: int
    target_vus: int
    duration_seconds: int
    requests: int = 0
    errors: int = 0
    rps: float = 0.0
    avg_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    error_rate_percent: float = 0.0
    status: str = "OK"


class PerformanceMetricSchema(BaseModel):
    endpoint: str
    vus: int
    vus_max: int = 0
    k6_steps: int = 1
    duration_seconds: int
    total_requests: int
    rps: float
    iterations: int = 0
    iterations_per_sec: float = 0.0
    data_received_bytes: int = 0
    data_received_rate_bps: float = 0.0
    data_sent_bytes: int = 0
    data_sent_rate_bps: float = 0.0
    p95_latency_ms: float
    avg_latency_ms: float
    error_rate_percent: float
    rate_limited_429_count: int = 0
    thresholds_passed: bool = True
    max_safe_vus: int | None = None
    breaking_point_step: int | None = None
    breaking_point_vus: int | None = None
    breaking_reason: str | None = None
    step_breakdown: list[LoadStepMetricSchema] = Field(default_factory=list)
    timings: dict[str, TimingBreakdownSchema] = Field(default_factory=dict)


class ReportSummarySchema(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total_endpoints: int = 0
    sqlmap_candidates: int = 0
    performance_score: str = "healthy"


class UnifiedReportSchema(BaseModel):
    scan_id: str
    target: str
    generated_at: datetime
    summary: ReportSummarySchema
    findings: list[FindingSchema] = Field(default_factory=list)
    endpoints: list[NetworkEventSchema] = Field(default_factory=list)
    performance_metrics: list[PerformanceMetricSchema] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class AIConfigOverrideSchema(BaseModel):
    base_url: str | None = None
    api_key: str | None = None
    model: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=1.0)


class ExportDocumentRequest(BaseModel):
    format: ReportFormat | None = None
    language: str | None = None
    sections: list[str] | None = None
    ai: AIConfigOverrideSchema | None = None


class ReplayRequestPayload(BaseModel):
    scan_id: str | None = None
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""


class AppSettingsUpdate(BaseModel):
    ai_base_url: str | None = None
    ai_api_key: str | None = None
    ai_model: str | None = None
    default_language: str | None = None
    default_format: ReportFormat | None = None
    default_sections: list[str] | None = None
    redact_sensitive_data: bool | None = None
    max_cpu_percent: int | None = Field(default=None, ge=25, le=100)
    gpu_mode: str | None = Field(default=None, pattern="^(auto|gpu|cpu)$")
    browser_view_mode: str | None = Field(default=None, pattern="^(off|screencast|novnc)$")


class LocalAiPullRequest(BaseModel):
    model: str = Field(min_length=1, max_length=120)
    base_url: str | None = None


class TerminalExecRequest(BaseModel):
    command: str = Field(min_length=1, max_length=2000)
