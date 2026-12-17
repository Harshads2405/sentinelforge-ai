"""add evidence expiration for retention enforcement

Revision ID: d71f8a2c4e90
Revises: c54e7b8a6d21
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "d71f8a2c4e90"
down_revision: Union[str, None] = "c54e7b8a6d21"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column("evidence_items", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_evidence_items_expires_at", "evidence_items", ["expires_at"], unique=False)

def downgrade() -> None:
    op.drop_index("ix_evidence_items_expires_at", table_name="evidence_items")
    op.drop_column("evidence_items", "expires_at")
