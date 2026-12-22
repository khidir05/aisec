"""SQLAlchemy ORM models for projects, scan jobs, findings, network traces, credentials, and reports."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.state_machine import ScanState
from app.db.session import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("proj"))
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    allowed_scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scans: Mapped[list[ScanJob]] = relationship(back_populates="project", cascade="all, delete-orphan")
    credentials: Mapped[list[ProjectCredential]] = relationship(back_populates="project", cascade="all, delete-orphan")


class ProjectCredential(Base):
    """Stores Persistent Crucial Keys encrypted with AES-256-GCM."""

    __tablename__ = "project_credentials"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("cred"))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    label: Mapped[str] = mapped_column(String(120), default="Default Crucial Key")
    key_type: Mapped[str] = mapped_column(String(40), default="credentials")
    encrypted_payload: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    project: Mapped[Project] = relationship(back_populates="credentials")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("scan"))
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    state: Mapped[str] = mapped_column(String(40), default=ScanState.START_TESTING.value, index=True)
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    allowed_scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    scan_config: Mapped[dict] = mapped_column(JSON, default=dict)
    pretest_report_config: Mapped[dict] = mapped_column(JSON, default=dict)
    crucial_key_prompt: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    secret_mode: Mapped[str] = mapped_column(String(20), default="NONE")  # NONE | EPHEMERAL | PERSISTENT
    persistent_credential_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    phase1_context: Mapped[dict] = mapped_column(JSON, default=dict)
    unified_report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    project: Mapped[Project] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    network_events: Mapped[list[NetworkEvent]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    logs: Mapped[list[ScanLog]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    documents: Mapped[list[ReportDocument]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("find"))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    finding_code: Mapped[str] = mapped_column(String(20), nullable=False)
    source_tool: Mapped[str] = mapped_column(String(30), nullable=False)  # zap | burp | sqlmap | k6
    category: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(512), nullable=False)
    parameter: Mapped[str | None] = mapped_column(String(120), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    raw_tool_output: Mapped[str] = mapped_column(Text, default="")

    scan: Mapped[ScanJob] = relationship(back_populates="findings")


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("net"))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    source_tool: Mapped[str] = mapped_column(String(30), default="zap")
    method: Mapped[str] = mapped_column(String(12), default="GET")
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    request_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    request_body: Mapped[str] = mapped_column(Text, default="")
    response_headers: Mapped[dict] = mapped_column(JSON, default=dict)
    response_snippet: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scan: Mapped[ScanJob] = relationship(back_populates="network_events")


class ScanLog(Base):
    __tablename__ = "scan_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    level: Mapped[str] = mapped_column(String(16), default="INFO")
    phase: Mapped[str] = mapped_column(String(40), default="START_TESTING")
    source: Mapped[str] = mapped_column(String(40), default="orchestrator")
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scan: Mapped[ScanJob] = relationship(back_populates="logs")


class ReportDocument(Base):
    __tablename__ = "report_documents"

    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: _new_id("doc"))
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # markdown | pdf | docx
    language: Mapped[str] = mapped_column(String(16), default="en")
    ai_endpoint: Mapped[str] = mapped_column(String(255), default="")
    ai_model: Mapped[str] = mapped_column(String(120), default="")
    content_markdown: Mapped[str] = mapped_column(Text, default="")
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scan: Mapped[ScanJob] = relationship(back_populates="documents")


class AppSettings(Base):
    __tablename__ = "app_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    ai_base_url: Mapped[str] = mapped_column(String(512), default="http://host.docker.internal:11434/v1")
    ai_api_key_encrypted: Mapped[str] = mapped_column(Text, default="")
    ai_model: Mapped[str] = mapped_column(String(120), default="llama3.1")
    default_language: Mapped[str] = mapped_column(String(16), default="en")
    default_format: Mapped[str] = mapped_column(String(16), default="markdown")
    redact_sensitive_data: Mapped[bool] = mapped_column(Boolean, default=True)
    max_cpu_percent: Mapped[int] = mapped_column(Integer, default=90)
    gpu_mode: Mapped[str] = mapped_column(String(16), default="auto")
    browser_view_mode: Mapped[str] = mapped_column(String(20), default="off")
    default_sections: Mapped[list[str]] = mapped_column(
        JSON,
        default=lambda: [
            "executive_summary",
            "scope_and_methodology",
            "vulnerability_findings",
            "performance_metrics",
            "remediation_plan",
        ],
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class AdminToken(Base):
    """Admin token generated for installs that did not configure AISEC_ADMIN_TOKEN."""

    __tablename__ = "admin_token"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
