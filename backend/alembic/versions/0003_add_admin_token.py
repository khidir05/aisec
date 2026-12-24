"""Add admin_token table for generated API tokens.

Revision ID: 0003_add_admin_token
Revises: 0002_add_redact_setting
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_add_admin_token"
down_revision = "0002_add_redact_setting"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("admin_token"):
        return
    op.create_table(
        "admin_token",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_encrypted", sa.Text(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("admin_token")
