"""Add redact_sensitive_data setting to app_settings.

Revision ID: 0002_add_redact_setting
Revises: 0001_initial_schema
Create Date: 2026-12-08
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_add_redact_setting"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "app_settings",
        sa.Column("redact_sensitive_data", sa.Boolean(), nullable=False, server_default=sa.true()),
    )


def downgrade() -> None:
    op.drop_column("app_settings", "redact_sensitive_data")
