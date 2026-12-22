"""add external repository credential references

Revision ID: f93a6c1d2e40
Revises: e82c4a7b1d30
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "f93a6c1d2e40"
down_revision: Union[str, None] = "e82c4a7b1d30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.add_column("repositories", sa.Column("credentials_secret_ref", sa.String(length=255), nullable=True))

def downgrade() -> None:
    op.drop_column("repositories", "credentials_secret_ref")
