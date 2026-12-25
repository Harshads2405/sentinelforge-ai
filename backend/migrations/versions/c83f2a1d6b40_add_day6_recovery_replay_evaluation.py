"""add Day 6 recovery, replay, and evaluation records

Revision ID: c83f2a1d6b40
Revises: b64d1e7f9a30
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c83f2a1d6b40"
down_revision: Union[str, None] = "b64d1e7f9a30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "recovery_runs",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("proposal_id", sa.Uuid(), nullable=True), sa.Column("execution_id", sa.Uuid(), nullable=True), sa.Column("requested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("idempotency_key", sa.String(length=120), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("verification_spec", sa.JSON(), nullable=False), sa.Column("result", sa.JSON(), nullable=True), sa.Column("error_message", sa.Text(), nullable=True), sa.Column("started_at", sa.DateTime(timezone=True), nullable=True), sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["remediation_executions.id"], ondelete="SET NULL"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["proposal_id"], ["remediation_proposals.id"], ondelete="SET NULL"), sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"], ondelete="SET NULL"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("project_id", "incident_id", "idempotency_key", name="uq_recovery_run_idempotency"),
    )
    op.create_index("ix_recovery_runs_incident_created", "recovery_runs", ["incident_id", "created_at"])
    op.create_index("ix_recovery_runs_project_status", "recovery_runs", ["project_id", "status"])

    op.create_table(
        "recovery_checks",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("recovery_run_id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("name", sa.String(length=120), nullable=False), sa.Column("check_type", sa.String(length=40), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("expected", sa.JSON(), nullable=True), sa.Column("observed", sa.JSON(), nullable=True), sa.Column("error_message", sa.Text(), nullable=True), sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False), sa.Column("duration_ms", sa.Integer(), nullable=True), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["recovery_run_id"], ["recovery_runs.id"], ondelete="CASCADE"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("recovery_run_id", "name", name="uq_recovery_check_name"),
    )
    op.create_index("ix_recovery_checks_run_created", "recovery_checks", ["recovery_run_id", "created_at"])

    op.create_table(
        "replay_runs",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("requested_by_user_id", sa.Uuid(), nullable=True), sa.Column("idempotency_key", sa.String(length=120), nullable=False), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("read_only", sa.Boolean(), nullable=False), sa.Column("source_snapshot", sa.JSON(), nullable=False), sa.Column("result", sa.JSON(), nullable=True), sa.Column("error_message", sa.Text(), nullable=True), sa.Column("started_at", sa.DateTime(timezone=True), nullable=True), sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"], ondelete="SET NULL"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("project_id", "incident_id", "idempotency_key", name="uq_replay_run_idempotency"),
    )
    op.create_index("ix_replay_runs_incident_created", "replay_runs", ["incident_id", "created_at"])
    op.create_index("ix_replay_runs_project_status", "replay_runs", ["project_id", "status"])

    op.create_table(
        "evaluation_results",
        sa.Column("id", sa.Uuid(), nullable=False), sa.Column("project_id", sa.Uuid(), nullable=False), sa.Column("incident_id", sa.Uuid(), nullable=False), sa.Column("recovery_run_id", sa.Uuid(), nullable=False), sa.Column("replay_run_id", sa.Uuid(), nullable=True), sa.Column("evaluated_by_user_id", sa.Uuid(), nullable=True), sa.Column("status", sa.String(length=30), nullable=False), sa.Column("scores", sa.JSON(), nullable=False), sa.Column("summary", sa.Text(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["evaluated_by_user_id"], ["users.id"], ondelete="SET NULL"), sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["recovery_run_id"], ["recovery_runs.id"], ondelete="CASCADE"), sa.ForeignKeyConstraint(["replay_run_id"], ["replay_runs.id"], ondelete="SET NULL"), sa.PrimaryKeyConstraint("id"), sa.UniqueConstraint("recovery_run_id", name="uq_evaluation_recovery_run"),
    )
    op.create_index("ix_evaluation_results_incident_created", "evaluation_results", ["incident_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_evaluation_results_incident_created", table_name="evaluation_results")
    op.drop_table("evaluation_results")
    op.drop_index("ix_replay_runs_project_status", table_name="replay_runs")
    op.drop_index("ix_replay_runs_incident_created", table_name="replay_runs")
    op.drop_table("replay_runs")
    op.drop_index("ix_recovery_checks_run_created", table_name="recovery_checks")
    op.drop_table("recovery_checks")
    op.drop_index("ix_recovery_runs_project_status", table_name="recovery_runs")
    op.drop_index("ix_recovery_runs_incident_created", table_name="recovery_runs")
    op.drop_table("recovery_runs")
