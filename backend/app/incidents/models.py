"""SQLAlchemy 2.0 ORM models for SentinelOps Phase 04 persistence."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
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


class ServiceRecord(Base):
    """Persistent microservice or infrastructure component in the service registry."""

    __tablename__ = "services"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    team: Mapped[str | None] = mapped_column(String(128), nullable=True)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="production")
    criticality: Mapped[str] = mapped_column(String(32), nullable=False, default="MEDIUM")
    criticality_weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    outbound_dependencies: Mapped[list["ServiceDependencyRecord"]] = relationship(
        foreign_keys="ServiceDependencyRecord.source_service_id",
        back_populates="source_service",
        cascade="all, delete-orphan",
    )
    inbound_dependencies: Mapped[list["ServiceDependencyRecord"]] = relationship(
        foreign_keys="ServiceDependencyRecord.target_service_id",
        back_populates="target_service",
        cascade="all, delete-orphan",
    )


class ServiceDependencyRecord(Base):
    """Directed dependency edge between services (upstream source -> downstream target)."""

    __tablename__ = "service_dependencies"
    __table_args__ = (
        UniqueConstraint("source_service_id", "target_service_id", "dependency_type", name="uq_service_dep_edge"),
        CheckConstraint("source_service_id != target_service_id", name="ck_no_self_dependency"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    source_service_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_service_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dependency_type: Mapped[str] = mapped_column(String(64), nullable=False, default="sync_http")
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    source_service: Mapped[ServiceRecord] = relationship(
        foreign_keys=[source_service_id], back_populates="outbound_dependencies"
    )
    target_service: Mapped[ServiceRecord] = relationship(
        foreign_keys=[target_service_id], back_populates="inbound_dependencies"
    )


class IncidentRecord(Base):
    """Authoritative persistent SRE incident record created from Phase 03 candidates."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_fingerprint_status", "fingerprint", "status"),
        Index("ix_incidents_primary_service_last_seen", "primary_service", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_number: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    primary_service: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    affected_services: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_candidate_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    candidate_links: Mapped[list["IncidentCandidateLink"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    events: Mapped[list["IncidentEventRecord"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEventRecord.timestamp.asc()",
    )
    evidence_items: Mapped[list["EvidenceRecord"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="EvidenceRecord.timestamp.asc()",
    )


class IncidentCandidateLink(Base):
    """Idempotency ledger tying every Phase 03 candidate_id to at most one incident."""

    __tablename__ = "incident_candidates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    candidate_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    candidate_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    candidate_status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN")
    signal_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)
    payload_summary: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    incident: Mapped[IncidentRecord] = relationship(back_populates="candidate_links")


class IncidentEventRecord(Base):
    """Append-only audit and lifecycle timeline event bound to an incident."""

    __tablename__ = "incident_events"
    __table_args__ = (Index("ix_incident_events_incident_ts", "incident_id", "timestamp"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    previous_value: Mapped[str | None] = mapped_column(String(256), nullable=True)
    new_value: Mapped[str | None] = mapped_column(String(256), nullable=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now, index=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    incident: Mapped[IncidentRecord] = relationship(back_populates="events")


@event.listens_for(IncidentEventRecord, "before_update")
def _prevent_timeline_update(_mapper: object, _connection: object, _target: object) -> None:
    """Enforce append-only immutability on incident timeline events."""
    raise ValueError("IncidentEventRecord is append-only and cannot be modified")


class EvidenceRecord(Base):
    """Structured, deduplicated evidence linked to an incident with full provenance."""

    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("incident_id", "dedup_key", name="uq_evidence_incident_dedup"),
        Index("ix_evidence_incident_type_ts", "incident_id", "evidence_type", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    source_signal_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    dedup_key: Mapped[str] = mapped_column(String(256), nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    structured_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utc_now)

    incident: Mapped[IncidentRecord] = relationship(back_populates="evidence_items")
