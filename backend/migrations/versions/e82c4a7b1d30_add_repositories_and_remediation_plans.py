"""add repositories, snapshots, and remediation plans

Revision ID: e82c4a7b1d30
Revises: d71f8a2c4e90
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "e82c4a7b1d30"
down_revision: Union[str, None] = "d71f8a2c4e90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table("repositories", sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("connected_by_user_id", sa.Uuid(), nullable=False), sa.Column("url", sa.String(length=2048), nullable=False), sa.Column("provider", sa.String(length=40), nullable=False), sa.Column("default_branch", sa.String(length=255), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("last_commit_sha", sa.String(length=80)), sa.Column("last_synced_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["connected_by_user_id"], ["users.id"], ondelete="RESTRICT"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("project_id", "url", name="uq_repository_project_url"))
    op.create_index("ix_repositories_project", "repositories", ["project_id"])
    op.create_table("repository_snapshots", sa.Column("id", sa.Uuid(), nullable=False), sa.Column("repository_id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("commit_sha", sa.String(length=80), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("metadata", sa.JSON(), nullable=False), sa.Column("error_message", sa.Text()), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"))
    op.create_index("ix_repository_snapshots_repo_created", "repository_snapshots", ["repository_id", "created_at"])
    op.create_table("remediation_plans", sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("repository_id", sa.Uuid()), sa.Column("created_by_user_id", sa.Uuid(), nullable=False), sa.Column("title", sa.String(length=255), nullable=False), sa.Column("summary", sa.Text(), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("risk", sa.String(length=30), nullable=False), sa.Column("test_strategy", sa.Text(), nullable=False), sa.Column("rollback_strategy", sa.Text(), nullable=False), sa.Column("confidence", sa.Float(), nullable=False), sa.Column("evidence_ids", sa.JSON(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="RESTRICT"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="SET NULL"), sa.PrimaryKeyConstraint("id"))
    op.create_index("ix_remediation_incident_created", "remediation_plans", ["incident_id", "created_at"]); op.create_index("ix_remediation_project_status", "remediation_plans", ["project_id", "status"])

def downgrade() -> None:
    op.drop_index("ix_remediation_project_status", table_name="remediation_plans"); op.drop_index("ix_remediation_incident_created", table_name="remediation_plans"); op.drop_table("remediation_plans"); op.drop_index("ix_repository_snapshots_repo_created", table_name="repository_snapshots"); op.drop_table("repository_snapshots"); op.drop_index("ix_repositories_project", table_name="repositories"); op.drop_table("repositories")
