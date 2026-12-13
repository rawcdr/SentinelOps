"""SQLAlchemy 2.0 ORM models for Phase 07 Independent Recovery Verification."""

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
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class RecoveryBaselineRecord(Base):
    """Pre-remediation metric baseline captured cleanly for post-action comparison."""

    __tablename__ = "recovery_baselines"
    __table_args__ = (Index("ix_recovery_baselines_inc_svc_metric", "incident_id", "service_name", "metric_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    service_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="development")
    metric_name: Mapped[str] = mapped_column(String(128), nullable=False)
    baseline_value: Mapped[float] = mapped_column(Float, nullable=False)
    aggregation_method: Mapped[str] = mapped_column(String(32), nullable=False, default="mean")
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    quality_status: Mapped[str] = mapped_column(String(32), nullable=False, default="VALID")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)


class RecoveryVerificationRecord(Base):
    """Independent post-remediation recovery verification run with idempotency tracking."""

    __tablename__ = "recovery_verifications"
    __table_args__ = (
        Index("ix_recovery_verif_inc_status", "incident_id", "status"),
        Index("ix_recovery_verif_exec", "execution_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    remediation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("remediation_plans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    execution_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("remediation_executions.id", ondelete="SET NULL"), nullable=True
    )
    baseline_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("recovery_baselines.id", ondelete="SET NULL"), nullable=True
    )
    affected_services: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    decision_reason: Mapped[str] = mapped_column(Text, nullable=False, default="Pending verification")
    verification_window: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="recovery-verifier")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    observations: Mapped[list["RecoveryObservationRecord"]] = relationship(
        back_populates="verification",
        cascade="all, delete-orphan",
        order_by="RecoveryObservationRecord.timestamp.asc()",
    )
    decisions: Mapped[list["RecoveryDecisionRecord"]] = relationship(
        back_populates="verification",
        cascade="all, delete-orphan",
        order_by="RecoveryDecisionRecord.evaluated_at.asc()",
    )


class RecoveryObservationRecord(Base):
    """Independent post-action observation across health, metrics, logs, traces, and SLOs."""

    __tablename__ = "recovery_observations"
    __table_args__ = (Index("ix_recovery_obs_verif_src_ts", "verification_id", "source_type", "timestamp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    verification_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("recovery_verifications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    metric_name: Mapped[str] = mapped_column(String(128), nullable=False)
    observed_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    expected_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    source_reference: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    details_json: Mapped[dict[str, Any]] = mapped_column("details", JSON, nullable=False, default=dict)

    verification: Mapped[RecoveryVerificationRecord] = relationship(back_populates="observations")


class RecoveryDecisionRecord(Base):
    """Append-only deterministic recovery verdict history (never silently overwritten)."""

    __tablename__ = "recovery_decisions"
    __table_args__ = (Index("ix_recovery_decisions_verif_ts", "verification_id", "evaluated_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    verification_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("recovery_verifications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    decision_reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    verification: Mapped[RecoveryVerificationRecord] = relationship(back_populates="decisions")


@event.listens_for(RecoveryDecisionRecord, "before_update")
def _prevent_decision_update(_mapper: object, _connection: object, _target: object) -> None:
    """Enforce append-only immutability on recovery decision history."""
    raise ValueError("RecoveryDecisionRecord is append-only and cannot be modified")
