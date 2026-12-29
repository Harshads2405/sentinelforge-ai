"""persist repository source indexes and durable knowledge ingestion jobs

Revision ID: e6b7c8d9f012
Revises: c6e1f8a2d904
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e6b7c8d9f012"
down_revision: Union[str, None] = "c6e1f8a2d904"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        "ix_audit_project_target_created",
        "audit_events",
        ["project_id", "target_id", "created_at"],
        unique=False,
    )
    op.create_table(
        "repository_files",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("snapshot_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("path", sa.String(length=2048), nullable=False),
        sa.Column("language", sa.String(length=40), nullable=True),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("symbols", sa.JSON(), nullable=False),
        sa.Column("dependencies", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id"], ["repository_snapshots.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "path", name="uq_repository_file_snapshot_path"),
    )
    op.create_index("ix_repository_files_project_path", "repository_files", ["project_id", "path"], unique=False)
    op.create_index("ix_repository_files_snapshot_language", "repository_files", ["snapshot_id", "language"], unique=False)
    op.create_table(
        "knowledge_ingestion_jobs",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("repository_snapshot_id", sa.UUID(), nullable=True),
        sa.Column("created_by_user_id", sa.UUID(), nullable=True),
        sa.Column("source_type", sa.String(length=60), nullable=False),
        sa.Column("source_reference", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_snapshot_id"], ["repository_snapshots.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_knowledge_jobs_status_next_attempt", "knowledge_ingestion_jobs", ["status", "next_attempt_at"], unique=False)
    op.create_index("ix_knowledge_jobs_project_created", "knowledge_ingestion_jobs", ["project_id", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_knowledge_jobs_project_created", table_name="knowledge_ingestion_jobs")
    op.drop_index("ix_knowledge_jobs_status_next_attempt", table_name="knowledge_ingestion_jobs")
    op.drop_table("knowledge_ingestion_jobs")
    op.drop_index("ix_repository_files_snapshot_language", table_name="repository_files")
    op.drop_index("ix_repository_files_project_path", table_name="repository_files")
    op.drop_table("repository_files")
    op.drop_index("ix_audit_project_target_created", table_name="audit_events")
