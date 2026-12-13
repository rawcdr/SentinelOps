"""Phase 07 independent recovery verification, baselines, observations, and append-only decisions.

Revision ID: 0004_phase07_recovery
Revises: 0003_phase06_remediation
Create Date: 2026-12-13 12:15:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase07_recovery"
down_revision: str | None = "0003_phase06_remediation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "recovery_baselines",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("service_name", sa.String(length=128), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("metric_name", sa.String(length=128), nullable=False),
        sa.Column("baseline_value", sa.Float(), nullable=False),
        sa.Column("aggregation_method", sa.String(length=32), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_references", sa.JSON(), nullable=False),
        sa.Column("quality_status", sa.String(length=32), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_recovery_baselines_incident_id", "recovery_baselines", ["incident_id"])
    op.create_index("ix_recovery_baselines_service_name", "recovery_baselines", ["service_name"])
    op.create_index(
        "ix_recovery_baselines_inc_svc_metric",
        "recovery_baselines",
        ["incident_id", "service_name", "metric_name"],
    )

    op.create_table(
        "recovery_verifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("remediation_id", sa.String(length=36), nullable=True),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("baseline_id", sa.String(length=36), nullable=True),
        sa.Column("affected_services", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("verification_window", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["baseline_id"], ["recovery_baselines.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["execution_id"], ["remediation_executions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["remediation_id"], ["remediation_plans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index("ix_recovery_verifications_incident_id", "recovery_verifications", ["incident_id"])
    op.create_index("ix_recovery_verifications_remediation_id", "recovery_verifications", ["remediation_id"])
    op.create_index("ix_recovery_verifications_status", "recovery_verifications", ["status"])
    op.create_index("ix_recovery_verif_inc_status", "recovery_verifications", ["incident_id", "status"])
    op.create_index("ix_recovery_verif_exec", "recovery_verifications", ["execution_id"])

    op.create_table(
        "recovery_observations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("verification_id", sa.String(length=36), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("service_name", sa.String(length=128), nullable=False),
        sa.Column("metric_name", sa.String(length=128), nullable=False),
        sa.Column("observed_value", sa.Float(), nullable=True),
        sa.Column("expected_value", sa.Float(), nullable=True),
        sa.Column("threshold", sa.Float(), nullable=True),
        sa.Column("passed", sa.Boolean(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_reference", sa.String(length=256), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["verification_id"], ["recovery_verifications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_recovery_observations_verification_id", "recovery_observations", ["verification_id"])
    op.create_index("ix_recovery_observations_source_type", "recovery_observations", ["source_type"])
    op.create_index("ix_recovery_observations_service_name", "recovery_observations", ["service_name"])
    op.create_index("ix_recovery_observations_status", "recovery_observations", ["status"])
    op.create_index(
        "ix_recovery_obs_verif_src_ts",
        "recovery_observations",
        ["verification_id", "source_type", "timestamp"],
    )

    op.create_table(
        "recovery_decisions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("verification_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("evidence_ids", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["verification_id"], ["recovery_verifications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_recovery_decisions_verification_id", "recovery_decisions", ["verification_id"])
    op.create_index("ix_recovery_decisions_status", "recovery_decisions", ["status"])
    op.create_index("ix_recovery_decisions_verif_ts", "recovery_decisions", ["verification_id", "evaluated_at"])


def downgrade() -> None:
    op.drop_index("ix_recovery_decisions_verif_ts", table_name="recovery_decisions")
    op.drop_index("ix_recovery_decisions_status", table_name="recovery_decisions")
    op.drop_index("ix_recovery_decisions_verification_id", table_name="recovery_decisions")
    op.drop_table("recovery_decisions")

    op.drop_index("ix_recovery_obs_verif_src_ts", table_name="recovery_observations")
    op.drop_index("ix_recovery_observations_status", table_name="recovery_observations")
    op.drop_index("ix_recovery_observations_service_name", table_name="recovery_observations")
    op.drop_index("ix_recovery_observations_source_type", table_name="recovery_observations")
    op.drop_index("ix_recovery_observations_verification_id", table_name="recovery_observations")
    op.drop_table("recovery_observations")

    op.drop_index("ix_recovery_verif_exec", table_name="recovery_verifications")
    op.drop_index("ix_recovery_verif_inc_status", table_name="recovery_verifications")
    op.drop_index("ix_recovery_verifications_status", table_name="recovery_verifications")
    op.drop_index("ix_recovery_verifications_remediation_id", table_name="recovery_verifications")
    op.drop_index("ix_recovery_verifications_incident_id", table_name="recovery_verifications")
    op.drop_table("recovery_verifications")

    op.drop_index("ix_recovery_baselines_inc_svc_metric", table_name="recovery_baselines")
    op.drop_index("ix_recovery_baselines_service_name", table_name="recovery_baselines")
    op.drop_index("ix_recovery_baselines_incident_id", table_name="recovery_baselines")
    op.drop_table("recovery_baselines")
