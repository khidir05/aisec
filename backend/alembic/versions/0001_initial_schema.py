"""Initial aisec schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("target_url", sa.String(512), nullable=False),
        sa.Column("allowed_scopes", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "project_credentials",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("project_id", sa.String(40), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("key_type", sa.String(40), nullable=False),
        sa.Column("encrypted_payload", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_project_credentials_project_id", "project_credentials", ["project_id"])

    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("project_id", sa.String(40), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("state", sa.String(40), nullable=False),
        sa.Column("target_url", sa.String(512), nullable=False),
        sa.Column("allowed_scopes", sa.JSON(), nullable=False),
        sa.Column("scan_config", sa.JSON(), nullable=False),
        sa.Column("pretest_report_config", sa.JSON(), nullable=False),
        sa.Column("crucial_key_prompt", sa.JSON(), nullable=True),
        sa.Column("secret_mode", sa.String(20), nullable=False),
        sa.Column("persistent_credential_id", sa.String(40), nullable=True),
        sa.Column("phase1_context", sa.JSON(), nullable=False),
        sa.Column("unified_report", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_scan_jobs_project_id", "scan_jobs", ["project_id"])
    op.create_index("ix_scan_jobs_state", "scan_jobs", ["state"])

    op.create_table(
        "findings",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("scan_id", sa.String(40), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_code", sa.String(20), nullable=False),
        sa.Column("source_tool", sa.String(30), nullable=False),
        sa.Column("category", sa.String(120), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("endpoint", sa.String(512), nullable=False),
        sa.Column("parameter", sa.String(120), nullable=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("raw_tool_output", sa.Text(), nullable=False),
    )
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])

    op.create_table(
        "network_events",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("scan_id", sa.String(40), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_tool", sa.String(30), nullable=False),
        sa.Column("method", sa.String(12), nullable=False),
        sa.Column("url", sa.String(1024), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("request_headers", sa.JSON(), nullable=False),
        sa.Column("request_body", sa.Text(), nullable=False),
        sa.Column("response_headers", sa.JSON(), nullable=False),
        sa.Column("response_snippet", sa.Text(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_network_events_scan_id", "network_events", ["scan_id"])

    op.create_table(
        "scan_logs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(40), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("phase", sa.String(40), nullable=False),
        sa.Column("source", sa.String(40), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_logs_scan_id", "scan_logs", ["scan_id"])

    op.create_table(
        "report_documents",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("scan_id", sa.String(40), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("format", sa.String(16), nullable=False),
        sa.Column("language", sa.String(16), nullable=False),
        sa.Column("ai_endpoint", sa.String(255), nullable=False),
        sa.Column("ai_model", sa.String(120), nullable=False),
        sa.Column("content_markdown", sa.Text(), nullable=False),
        sa.Column("file_path", sa.String(512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_report_documents_scan_id", "report_documents", ["scan_id"])

    op.create_table(
        "app_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ai_base_url", sa.String(512), nullable=False),
        sa.Column("ai_api_key_encrypted", sa.Text(), nullable=False),
        sa.Column("ai_model", sa.String(120), nullable=False),
        sa.Column("default_language", sa.String(16), nullable=False),
        sa.Column("default_format", sa.String(16), nullable=False),
        sa.Column("default_sections", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("app_settings")
    op.drop_index("ix_report_documents_scan_id", table_name="report_documents")
    op.drop_table("report_documents")
    op.drop_index("ix_scan_logs_scan_id", table_name="scan_logs")
    op.drop_table("scan_logs")
    op.drop_index("ix_network_events_scan_id", table_name="network_events")
    op.drop_table("network_events")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_scan_jobs_state", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_project_id", table_name="scan_jobs")
    op.drop_table("scan_jobs")
    op.drop_index("ix_project_credentials_project_id", table_name="project_credentials")
    op.drop_table("project_credentials")
    op.drop_table("projects")
