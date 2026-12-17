"""add investigation evidence, timeline, notes, and assignments

Revision ID: c54e7b8a6d21
Revises: a31d8c4e5f62
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c54e7b8a6d21"
down_revision: Union[str, None] = "a31d8c4e5f62"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table("evidence_items",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("source_type", sa.String(length=60), nullable=False), sa.Column("source_reference", sa.String(length=255), nullable=False), sa.Column("content_hash", sa.String(length=64), nullable=False), sa.Column("content", sa.JSON(), nullable=False), sa.Column("correlation_id", sa.String(length=120), nullable=True), sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False), sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False), sa.Column("retention_state", sa.String(length=30), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("project_id", "source_reference", "content_hash", name="uq_evidence_source_hash"))
    op.create_index("ix_evidence_incident_time", "evidence_items", ["incident_id", "occurred_at"]); op.create_index("ix_evidence_project_time", "evidence_items", ["project_id", "occurred_at"]); op.create_index("ix_evidence_correlation", "evidence_items", ["correlation_id"])
    op.create_table("incident_timeline_entries",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("event_type", sa.String(length=60), nullable=False), sa.Column("source", sa.String(length=60), nullable=False), sa.Column("source_id", sa.String(length=80), nullable=True), sa.Column("summary", sa.JSON(), nullable=False), sa.Column("correlation_id", sa.String(length=120), nullable=True), sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"))
    op.create_index("ix_timeline_incident_time", "incident_timeline_entries", ["incident_id", "occurred_at"]); op.create_index("ix_timeline_correlation", "incident_timeline_entries", ["correlation_id"]); op.create_index("ix_incident_timeline_entries_created_at", "incident_timeline_entries", ["created_at"])
    op.create_table("investigation_notes", sa.Column("id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("author_user_id", sa.Uuid(), nullable=False), sa.Column("body", sa.Text(), nullable=False), sa.Column("version", sa.Integer(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["author_user_id"], ["users.id"], ondelete="RESTRICT"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"))
    op.create_index("ix_notes_incident_created", "investigation_notes", ["incident_id", "created_at"])
    op.create_table("investigation_assignments", sa.Column("id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("assignee_user_id", sa.Uuid(), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False), sa.ForeignKeyConstraint(["assignee_user_id"], ["users.id"], ondelete="RESTRICT"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("incident_id", name="uq_investigation_assignment_incident"))

def downgrade() -> None:
    op.drop_table("investigation_assignments"); op.drop_index("ix_notes_incident_created", table_name="investigation_notes"); op.drop_table("investigation_notes"); op.drop_index("ix_incident_timeline_entries_created_at", table_name="incident_timeline_entries"); op.drop_index("ix_timeline_correlation", table_name="incident_timeline_entries"); op.drop_index("ix_timeline_incident_time", table_name="incident_timeline_entries"); op.drop_table("incident_timeline_entries"); op.drop_index("ix_evidence_correlation", table_name="evidence_items"); op.drop_index("ix_evidence_project_time", table_name="evidence_items"); op.drop_index("ix_evidence_incident_time", table_name="evidence_items"); op.drop_table("evidence_items")
