"""Transaction-safe SQLAlchemy repository for incidents, timeline events, and candidates."""

from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.incidents.models import (
    EvidenceRecord,
    IncidentCandidateLink,
    IncidentEventRecord,
    IncidentRecord,
)


class IncidentNotFoundError(LookupError):
    """Raised when an incident cannot be resolved by ID or incident_number."""


class IncidentRepository:
    """Data-access layer enforcing compact incident storage and append-only timelines."""

    def get_incident(self, session: Session, identifier: str) -> IncidentRecord:
        """Resolve an incident by UUID ``id`` or ``incident_number``."""
        rec = session.scalar(
            select(IncidentRecord).where(
                (IncidentRecord.id == identifier) | (IncidentRecord.incident_number == identifier)
            )
        )
        if rec is None:
            raise IncidentNotFoundError(f"Incident '{identifier}' not found")
        return rec

    def find_link_by_candidate_id(self, session: Session, candidate_id: str) -> IncidentCandidateLink | None:
        """Check idempotency ledger for an already-processed Phase 03 candidate."""
        return session.scalar(select(IncidentCandidateLink).where(IncidentCandidateLink.candidate_id == candidate_id))

    def find_active_incidents(
        self,
        session: Session,
        *,
        primary_service: str | None = None,
        include_resolved: bool = True,
    ) -> list[IncidentRecord]:
        """Return candidate-eligible non-closed incidents ordered by most recent activity."""
        excluded = ("CLOSED",) if include_resolved else ("RESOLVED", "CLOSED")
        stmt: Select[tuple[IncidentRecord]] = select(IncidentRecord).where(IncidentRecord.status.notin_(excluded))
        if primary_service:
            # Also load recent active incidents whose primary matches or include all non-closed within reasonable limit
            stmt = stmt.where((IncidentRecord.primary_service == primary_service) | (IncidentRecord.status != "CLOSED"))
        return list(session.scalars(stmt.order_by(IncidentRecord.last_seen_at.desc()).limit(200)).all())

    def next_incident_number(self, session: Session) -> str:
        """Generate the next sequential human-readable incident number (INC-000001)."""
        latest = session.scalar(
            select(IncidentRecord.incident_number).order_by(IncidentRecord.incident_number.desc()).limit(1)
        )
        if not latest:
            return "INC-000001"
        try:
            seq = int(latest.split("-")[-1]) + 1
        except ValueError:
            count = session.scalar(select(func.count(IncidentRecord.id))) or 0
            seq = int(count) + 1
        return f"INC-{seq:06d}"

    def append_event(
        self,
        session: Session,
        *,
        incident_id: str,
        event_type: str,
        actor: str,
        reason: str,
        previous_value: str | None = None,
        new_value: str | None = None,
        timestamp: datetime | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> IncidentEventRecord:
        """Append an immutable timeline record inside the active transaction."""
        kwargs: dict[str, Any] = {
            "incident_id": incident_id,
            "event_type": event_type,
            "previous_value": previous_value,
            "new_value": new_value,
            "actor": actor,
            "reason": reason,
            "metadata_json": metadata or {},
        }
        if timestamp is not None:
            kwargs["timestamp"] = timestamp
        ev = IncidentEventRecord(**kwargs)
        session.add(ev)
        return ev

    def list_incidents(
        self,
        session: Session,
        *,
        status: str | None = None,
        severity: str | None = None,
        service: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[IncidentRecord]]:
        """Filter and paginate incidents in deterministic newest-first order."""
        stmt: Select[tuple[IncidentRecord]] = select(IncidentRecord)
        if status:
            stmt = stmt.where(IncidentRecord.status == status)
        if severity:
            stmt = stmt.where(IncidentRecord.severity == severity)
        if start_time:
            stmt = stmt.where(IncidentRecord.last_seen_at >= start_time)
        if end_time:
            stmt = stmt.where(IncidentRecord.first_seen_at <= end_time)

        rows = list(
            session.scalars(
                stmt.order_by(IncidentRecord.last_seen_at.desc(), IncidentRecord.incident_number.desc())
            ).all()
        )
        if service:
            rows = [r for r in rows if r.primary_service == service or service in (r.affected_services or [])]
        return len(rows), rows[offset : offset + limit]

    def list_timeline(
        self,
        session: Session,
        incident_id: str,
        *,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[IncidentEventRecord]]:
        """Retrieve append-only timeline events in chronological order."""
        stmt: Select[tuple[IncidentEventRecord]] = select(IncidentEventRecord).where(
            IncidentEventRecord.incident_id == incident_id
        )
        if event_type:
            stmt = stmt.where(IncidentEventRecord.event_type == event_type)
        rows = list(session.scalars(stmt.order_by(IncidentEventRecord.timestamp.asc())).all())
        return len(rows), rows[offset : offset + limit]

    def count_links_and_evidence(self, session: Session, incident_id: str) -> tuple[list[str], int, int]:
        """Return (candidate_ids, evidence_count, timeline_count) for IncidentDetail."""
        cids = list(
            session.scalars(
                select(IncidentCandidateLink.candidate_id)
                .where(IncidentCandidateLink.incident_id == incident_id)
                .order_by(IncidentCandidateLink.received_at.asc())
            ).all()
        )
        ev_cnt = int(
            session.scalar(select(func.count(EvidenceRecord.id)).where(EvidenceRecord.incident_id == incident_id)) or 0
        )
        tl_cnt = int(
            session.scalar(
                select(func.count(IncidentEventRecord.id)).where(IncidentEventRecord.incident_id == incident_id)
            )
            or 0
        )
        return cids, ev_cnt, tl_cnt
