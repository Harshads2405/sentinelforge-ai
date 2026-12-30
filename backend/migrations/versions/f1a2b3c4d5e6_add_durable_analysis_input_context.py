"""add durable input context for asynchronous analysis jobs

Revision ID: f1a2b3c4d5e6
Revises: e6b7c8d9f012
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f1a2b3c4d5e6"
down_revision: Union[str, None] = "e6b7c8d9f012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("analysis_runs", sa.Column("input_context", sa.JSON(), nullable=True))
    op.create_index("ix_analysis_runs_queued_created", "analysis_runs", ["status", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_analysis_runs_queued_created", table_name="analysis_runs")
    op.drop_column("analysis_runs", "input_context")
