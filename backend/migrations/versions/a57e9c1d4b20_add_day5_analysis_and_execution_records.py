"""add Day 5 analysis, remediation proposal, and execution records

Revision ID: a57e9c1d4b20
Revises: f93a6c1d2e40
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a57e9c1d4b20"
down_revision: Union[str, None] = "f93a6c1d2e40"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "analysis_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("repository_snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("model", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("input_hash", sa.String(length=64), nullable=False),
        sa.Column("context_metadata", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_snapshot_id"], ["repository_snapshots.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_analysis_runs_incident_created", "analysis_runs", ["incident_id", "created_at"])
    op.create_index("ix_analysis_runs_project_status", "analysis_runs", ["project_id", "status"])

    op.create_table(
        "remediation_proposals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("remediation_plan_id", sa.Uuid(), nullable=True),
        sa.Column("analysis_run_id", sa.Uuid(), nullable=True),
        sa.Column("repository_snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("base_commit_sha", sa.String(length=80), nullable=False),
        sa.Column("patch_digest", sa.String(length=64), nullable=False),
        sa.Column("candidate_paths", sa.JSON(), nullable=False),
        sa.Column("patch_diff", sa.Text(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("test_strategy", sa.Text(), nullable=False),
        sa.Column("rollback_strategy", sa.Text(), nullable=False),
        sa.Column("risk", sa.String(length=30), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["analysis_run_id"], ["analysis_runs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["remediation_plan_id"], ["remediation_plans.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["repository_snapshot_id"], ["repository_snapshots.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_proposals_incident_created", "remediation_proposals", ["incident_id", "created_at"])
    op.create_index("ix_remediation_proposals_project_status", "remediation_proposals", ["project_id", "status"])

    op.create_table(
        "remediation_executions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("project_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("remediation_plan_id", sa.Uuid(), nullable=True),
        sa.Column("proposal_id", sa.Uuid(), nullable=True),
        sa.Column("approved_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("executed_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("approval_digest", sa.String(length=64), nullable=True),
        sa.Column("command", sa.String(length=255), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("stdout", sa.Text(), nullable=True),
        sa.Column("stderr", sa.Text(), nullable=True),
        sa.Column("workspace_metadata", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approved_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["executed_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["remediation_plan_id"], ["remediation_plans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_executions_plan_created", "remediation_executions", ["remediation_plan_id", "created_at"])
    op.create_index("ix_remediation_executions_project_status", "remediation_executions", ["project_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_remediation_executions_project_status", table_name="remediation_executions")
    op.drop_index("ix_remediation_executions_plan_created", table_name="remediation_executions")
    op.drop_table("remediation_executions")
    op.drop_index("ix_remediation_proposals_project_status", table_name="remediation_proposals")
    op.drop_index("ix_remediation_proposals_incident_created", table_name="remediation_proposals")
    op.drop_table("remediation_proposals")
    op.drop_index("ix_analysis_runs_project_status", table_name="analysis_runs")
    op.drop_index("ix_analysis_runs_incident_created", table_name="analysis_runs")
    op.drop_table("analysis_runs")
