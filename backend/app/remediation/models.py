"""SQLAlchemy 2.0 ORM models for Phase 06 Remediation Plans, Policies, Approvals, Execution & Audit."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class RemediationActionRecord(Base):
    """Registered allowlisted remediation action metadata persisted in PostgreSQL."""

    __tablename__ = "remediation_actions"

    action_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    rollback_capable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rollback_action_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timeout_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    parameter_schema: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    preconditions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    expected_outcome: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )


class RemediationPolicyRecord(Base):
    """Deterministic governance policy rules stored independently of LLM state."""

    __tablename__ = "remediation_policies"

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="*")
    require_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    auto_authorize_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    default_deny: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    require_evidence: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    min_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    max_executions_per_incident: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    allowed_actions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )


class RemediationPlanRecord(Base):
    """Versioned remediation proposal linked to an incident and optional Phase 05 investigation."""

    __tablename__ = "remediation_plans"
    __table_args__ = (
        Index("ix_remediation_plans_incident_status", "incident_id", "plan_status"),
        Index("ix_remediation_plans_target_service", "target_service"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    plan_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    plan_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    proposed_action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_service: Mapped[str] = mapped_column(String(128), nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="development")
    action_parameters: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    expected_outcome: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    estimated_impact: Mapped[str] = mapped_column(Text, nullable=False, default="")
    rollback_strategy: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    preconditions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    postconditions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    plan_status: Mapped[str] = mapped_column(String(32), nullable=False, default="DRAFT", index=True)
    last_policy_decision: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="remediation-planner")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    approvals: Mapped[list["RemediationApprovalRecord"]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="RemediationApprovalRecord.requested_at.asc()"
    )
    executions: Mapped[list["RemediationExecutionRecord"]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="RemediationExecutionRecord.started_at.asc()"
    )
    rollbacks: Mapped[list["RemediationRollbackRecord"]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="RemediationRollbackRecord.started_at.asc()"
    )
    audit_events: Mapped[list["RemediationAuditEventRecord"]] = relationship(
        back_populates="plan", cascade="all, delete-orphan", order_by="RemediationAuditEventRecord.timestamp.asc()"
    )


class RemediationApprovalRecord(Base):
    """Explicit human approval tied to exact plan_version & plan_hash."""

    __tablename__ = "remediation_approvals"
    __table_args__ = (Index("ix_remediation_approvals_rem_ver", "remediation_id", "plan_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    remediation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    plan_version: Mapped[int] = mapped_column(Integer, nullable=False)
    plan_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    plan: Mapped[RemediationPlanRecord] = relationship(back_populates="approvals")


class RemediationExecutionRecord(Base):
    """Controlled execution record preserving pre/post simulated state & idempotency key."""

    __tablename__ = "remediation_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    remediation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    approval_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("remediation_approvals.id", ondelete="SET NULL"), nullable=True
    )
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    action_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_service: Mapped[str] = mapped_column(String(128), nullable=False)
    adapter_name: Mapped[str] = mapped_column(String(64), nullable=False, default="simulated_infra")
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    pre_state: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    post_state: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    output: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    verified_outcome: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    executed_by: Mapped[str] = mapped_column(String(128), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    plan: Mapped[RemediationPlanRecord] = relationship(back_populates="executions")


class RemediationRollbackRecord(Base):
    """Rollback execution record enforcing at-most-once rollback per execution_id."""

    __tablename__ = "remediation_rollbacks"
    __table_args__ = (UniqueConstraint("execution_id", name="uq_rollback_execution_once"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    remediation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_executions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    restored_state: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    plan: Mapped[RemediationPlanRecord] = relationship(back_populates="rollbacks")


class RemediationAuditEventRecord(Base):
    """Append-only governance and execution audit trail."""

    __tablename__ = "remediation_audit_events"
    __table_args__ = (Index("ix_rem_audit_rem_ts", "remediation_id", "timestamp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    remediation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    previous_state: Mapped[str | None] = mapped_column(String(64), nullable=True)
    new_state: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now, index=True)

    plan: Mapped[RemediationPlanRecord] = relationship(back_populates="audit_events")


@event.listens_for(RemediationAuditEventRecord, "before_update")
def _prevent_audit_update(_mapper: object, _connection: object, _target: object) -> None:
    """Enforce strict append-only immutability on remediation audit history."""
    raise ValueError("RemediationAuditEventRecord is append-only and cannot be modified")
