"""add user token version for access-token revocation

Revision ID: 9f2c1a7e4b11
Revises: 7367a9a9fc4b
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9f2c1a7e4b11"
down_revision: Union[str, None] = "7367a9a9fc4b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("users", sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"))
    op.alter_column("users", "token_version", server_default=None)


def downgrade() -> None:
    op.drop_column("users", "token_version")
