"""add proposal approval binding

Revision ID: b64d1e7f9a30
Revises: a57e9c1d4b20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b64d1e7f9a30"
down_revision: Union[str, None] = "a57e9c1d4b20"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("remediation_proposals", sa.Column("approved_by_user_id", sa.Uuid(), nullable=True))
    op.add_column("remediation_proposals", sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("remediation_proposals", sa.Column("approval_digest", sa.String(length=64), nullable=True))
    op.create_foreign_key("fk_remediation_proposals_approved_by_user", "remediation_proposals", "users", ["approved_by_user_id"], ["id"], ondelete="SET NULL")


def downgrade() -> None:
    op.drop_constraint("fk_remediation_proposals_approved_by_user", "remediation_proposals", type_="foreignkey")
    op.drop_column("remediation_proposals", "approval_digest")
    op.drop_column("remediation_proposals", "approved_at")
    op.drop_column("remediation_proposals", "approved_by_user_id")
