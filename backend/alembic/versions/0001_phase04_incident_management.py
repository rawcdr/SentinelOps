"""Phase 04 incident management, evidence intelligence, and service registry schema.

Revision ID: 0001_phase04_incidents
Revises:
Create Date: 2026-12-13 06:25:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_phase04_incidents"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "services",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("service_name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("owner", sa.String(length=128), nullable=True),
        sa.Column("team", sa.String(length=128), nullable=True),
        sa.Column("environment", sa.String(length=64), nullable=False, server_default="production"),
        sa.Column("criticality", sa.String(length=32), nullable=False, server_default="MEDIUM"),
        sa.Column("criticality_weight", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("service_name"),
    )
    op.create_index("ix_services_service_name", "services", ["service_name"], unique=True)

    op.create_table(
        "service_dependencies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("source_service_id", sa.String(length=36), nullable=False),
        sa.Column("target_service_id", sa.String(length=36), nullable=False),
        sa.Column("dependency_type", sa.String(length=64), nullable=False, server_default="sync_http"),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("source_service_id != target_service_id", name="ck_no_self_dependency"),
        sa.ForeignKeyConstraint(["source_service_id"], ["services.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_service_id"], ["services.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_service_id", "target_service_id", "dependency_type", name="uq_service_dep_edge"),
    )
    op.create_index("ix_service_dependencies_source_service_id", "service_dependencies", ["source_service_id"])
    op.create_index("ix_service_dependencies_target_service_id", "service_dependencies", ["target_service_id"])

    op.create_table(
        "incidents",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_number", sa.String(length=32), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="MEDIUM"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("primary_service", sa.String(length=128), nullable=False),
        sa.Column("affected_services", sa.JSON(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_candidate_id", sa.String(length=128), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_number"),
    )
    op.create_index("ix_incidents_fingerprint", "incidents", ["fingerprint"])
    op.create_index("ix_incidents_fingerprint_status", "incidents", ["fingerprint", "status"])
    op.create_index("ix_incidents_incident_number", "incidents", ["incident_number"], unique=True)
    op.create_index("ix_incidents_primary_service", "incidents", ["primary_service"])
    op.create_index("ix_incidents_primary_service_last_seen", "incidents", ["primary_service", "last_seen_at"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_source_candidate_id", "incidents", ["source_candidate_id"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_status_severity", "incidents", ["status", "severity"])

    op.create_table(
        "incident_candidates",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("candidate_id", sa.String(length=128), nullable=False),
        sa.Column("candidate_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("candidate_status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("signal_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload_summary", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("candidate_id"),
    )
    op.create_index("ix_incident_candidates_candidate_fingerprint", "incident_candidates", ["candidate_fingerprint"])
    op.create_index("ix_incident_candidates_candidate_id", "incident_candidates", ["candidate_id"], unique=True)
    op.create_index("ix_incident_candidates_incident_id", "incident_candidates", ["incident_id"])

    op.create_table(
        "incident_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("previous_value", sa.String(length=256), nullable=True),
        sa.Column("new_value", sa.String(length=256), nullable=True),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_events_event_type", "incident_events", ["event_type"])
    op.create_index("ix_incident_events_incident_id", "incident_events", ["incident_id"])
    op.create_index("ix_incident_events_incident_ts", "incident_events", ["incident_id", "timestamp"])
    op.create_index("ix_incident_events_timestamp", "incident_events", ["timestamp"])

    op.create_table(
        "evidence",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_type", sa.String(length=64), nullable=False),
        sa.Column("source_event_id", sa.String(length=128), nullable=True),
        sa.Column("source_signal_id", sa.String(length=128), nullable=True),
        sa.Column("dedup_key", sa.String(length=256), nullable=False),
        sa.Column("service_name", sa.String(length=128), nullable=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("structured_payload", sa.JSON(), nullable=False),
        sa.Column("provenance", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "dedup_key", name="uq_evidence_incident_dedup"),
    )
    op.create_index("ix_evidence_evidence_type", "evidence", ["evidence_type"])
    op.create_index("ix_evidence_incident_id", "evidence", ["incident_id"])
    op.create_index("ix_evidence_incident_type_ts", "evidence", ["incident_id", "evidence_type", "timestamp"])
    op.create_index("ix_evidence_service_name", "evidence", ["service_name"])
    op.create_index("ix_evidence_source_event_id", "evidence", ["source_event_id"])
    op.create_index("ix_evidence_source_signal_id", "evidence", ["source_signal_id"])
    op.create_index("ix_evidence_timestamp", "evidence", ["timestamp"])


def downgrade() -> None:
    op.drop_table("evidence")
    op.drop_table("incident_events")
    op.drop_table("incident_candidates")
    op.drop_table("incidents")
    op.drop_table("service_dependencies")
    op.drop_table("services")
