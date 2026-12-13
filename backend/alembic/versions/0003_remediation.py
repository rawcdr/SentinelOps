"""Phase 06 remediation planning, policies, approvals, executions, rollbacks, and audit log.

Revision ID: 0003_phase06_remediation
Revises: 0002_phase05_investigations
Create Date: 2026-12-13 08:10:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase06_remediation"
down_revision: str | None = "0002_phase05_investigations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "remediation_actions",
        sa.Column("action_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("rollback_capable", sa.Boolean(), nullable=False),
        sa.Column("rollback_action_id", sa.String(length=64), nullable=True),
        sa.Column("timeout_seconds", sa.Float(), nullable=False),
        sa.Column("parameter_schema", sa.JSON(), nullable=False),
        sa.Column("preconditions", sa.JSON(), nullable=False),
        sa.Column("expected_outcome", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("action_id"),
    )

    op.create_table(
        "remediation_policies",
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("require_approval", sa.Boolean(), nullable=False),
        sa.Column("auto_authorize_allowed", sa.Boolean(), nullable=False),
        sa.Column("default_deny", sa.Boolean(), nullable=False),
        sa.Column("require_evidence", sa.Boolean(), nullable=False),
        sa.Column("min_confidence", sa.Float(), nullable=False),
        sa.Column("max_executions_per_incident", sa.Integer(), nullable=False),
        sa.Column("allowed_actions", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("policy_id"),
    )

    op.create_table(
        "remediation_plans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("plan_version", sa.Integer(), nullable=False),
        sa.Column("plan_hash", sa.String(length=64), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("proposed_action", sa.String(length=64), nullable=False),
        sa.Column("target_service", sa.String(length=128), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("action_parameters", sa.JSON(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("expected_outcome", sa.JSON(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("estimated_impact", sa.Text(), nullable=False),
        sa.Column("rollback_strategy", sa.JSON(), nullable=False),
        sa.Column("preconditions", sa.JSON(), nullable=False),
        sa.Column("postconditions", sa.JSON(), nullable=False),
        sa.Column("plan_status", sa.String(length=32), nullable=False),
        sa.Column("last_policy_decision", sa.JSON(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_plans_incident_id", "remediation_plans", ["incident_id"])
    op.create_index("ix_remediation_plans_incident_status", "remediation_plans", ["incident_id", "plan_status"])
    op.create_index("ix_remediation_plans_investigation_id", "remediation_plans", ["investigation_id"])
    op.create_index("ix_remediation_plans_plan_status", "remediation_plans", ["plan_status"])
    op.create_index("ix_remediation_plans_proposed_action", "remediation_plans", ["proposed_action"])
    op.create_index("ix_remediation_plans_risk_level", "remediation_plans", ["risk_level"])
    op.create_index("ix_remediation_plans_target_service", "remediation_plans", ["target_service"])

    op.create_table(
        "remediation_approvals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("remediation_id", sa.String(length=36), nullable=False),
        sa.Column("plan_version", sa.Integer(), nullable=False),
        sa.Column("plan_hash", sa.String(length=64), nullable=False),
        sa.Column("requested_by", sa.String(length=128), nullable=False),
        sa.Column("reviewed_by", sa.String(length=128), nullable=True),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["remediation_id"], ["remediation_plans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_approvals_decision", "remediation_approvals", ["decision"])
    op.create_index("ix_remediation_approvals_rem_ver", "remediation_approvals", ["remediation_id", "plan_version"])
    op.create_index("ix_remediation_approvals_remediation_id", "remediation_approvals", ["remediation_id"])

    op.create_table(
        "remediation_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("remediation_id", sa.String(length=36), nullable=False),
        sa.Column("approval_id", sa.String(length=36), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("action_id", sa.String(length=64), nullable=False),
        sa.Column("target_service", sa.String(length=128), nullable=False),
        sa.Column("adapter_name", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("pre_state", sa.JSON(), nullable=False),
        sa.Column("post_state", sa.JSON(), nullable=False),
        sa.Column("output", sa.JSON(), nullable=False),
        sa.Column("verified_outcome", sa.Boolean(), nullable=False),
        sa.Column("error_details", sa.Text(), nullable=True),
        sa.Column("executed_by", sa.String(length=128), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(["approval_id"], ["remediation_approvals.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["remediation_id"], ["remediation_plans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index(
        "ix_remediation_executions_idempotency_key", "remediation_executions", ["idempotency_key"], unique=True
    )
    op.create_index("ix_remediation_executions_remediation_id", "remediation_executions", ["remediation_id"])
    op.create_index("ix_remediation_executions_status", "remediation_executions", ["status"])

    op.create_table(
        "remediation_rollbacks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("remediation_id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("restored_state", sa.JSON(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("error_details", sa.Text(), nullable=True),
        sa.Column("triggered_by", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(["execution_id"], ["remediation_executions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["remediation_id"], ["remediation_plans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_id", name="uq_rollback_execution_once"),
    )
    op.create_index("ix_remediation_rollbacks_execution_id", "remediation_rollbacks", ["execution_id"])
    op.create_index("ix_remediation_rollbacks_remediation_id", "remediation_rollbacks", ["remediation_id"])

    op.create_table(
        "remediation_audit_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("remediation_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("previous_state", sa.String(length=64), nullable=True),
        sa.Column("new_state", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["remediation_id"], ["remediation_plans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rem_audit_rem_ts", "remediation_audit_events", ["remediation_id", "timestamp"])
    op.create_index("ix_remediation_audit_events_event_type", "remediation_audit_events", ["event_type"])
    op.create_index("ix_remediation_audit_events_incident_id", "remediation_audit_events", ["incident_id"])
    op.create_index("ix_remediation_audit_events_remediation_id", "remediation_audit_events", ["remediation_id"])
    op.create_index("ix_remediation_audit_events_timestamp", "remediation_audit_events", ["timestamp"])


def downgrade() -> None:
    op.drop_table("remediation_audit_events")
    op.drop_table("remediation_rollbacks")
    op.drop_table("remediation_executions")
    op.drop_table("remediation_approvals")
    op.drop_table("remediation_plans")
    op.drop_table("remediation_policies")
    op.drop_table("remediation_actions")
