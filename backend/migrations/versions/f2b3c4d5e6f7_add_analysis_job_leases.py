"""add retry and lease fields to analysis jobs

Revision ID: f2b3c4d5e6f7
Revises: f1a2b3c4d5e6
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f2b3c4d5e6f7"
down_revision: Union[str, None] = "f1a2b3c4d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("analysis_runs", sa.Column("attempts", sa.Integer(), server_default="0", nullable=False))
    op.add_column("analysis_runs", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("analysis_runs", sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE analysis_runs SET next_attempt_at = created_at WHERE next_attempt_at IS NULL")
    op.alter_column("analysis_runs", "next_attempt_at", nullable=False)
    op.create_index("ix_analysis_runs_status_next_attempt", "analysis_runs", ["status", "next_attempt_at"])


def downgrade() -> None:
    op.drop_index("ix_analysis_runs_status_next_attempt", table_name="analysis_runs")
    op.drop_column("analysis_runs", "locked_at")
    op.drop_column("analysis_runs", "next_attempt_at")
    op.drop_column("analysis_runs", "attempts")
