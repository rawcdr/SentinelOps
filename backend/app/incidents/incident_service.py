"""High-level Phase 04 Incident Management, Lifecycle, Evidence & Registry service."""

import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from prometheus_client import Counter, Histogram
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config.settings import Settings
from app.database.base import Base, ensure_utc
from app.database.session import build_engine, build_session_factory, transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import SeverityLevel
from app.detection.scoring.severity import max_severity
from app.incidents.evidence_service import EvidenceService
from app.incidents.fingerprint import (
    can_merge_candidate_into_incident,
    compute_incident_fingerprint,
    select_primary_service,
)
from app.incidents.lifecycle import InvalidTransitionError, event_type_for_status, validate_transition
from app.incidents.models import (
    EvidenceRecord,
    IncidentCandidateLink,
    IncidentRecord,
)
from app.incidents.repository import IncidentNotFoundError, IncidentRepository
from app.incidents.schemas.evidence import EvidenceSchema, PaginatedEvidenceResponse
from app.incidents.schemas.incident import (
    CandidateIngestResponse,
    IncidentDetail,
    IncidentEventSchema,
    IncidentStatistics,
    IncidentStatus,
    IncidentSummary,
    PaginatedIncidentsResponse,
    PaginatedTimelineResponse,
    SeverityChangeRequest,
    TransitionRequest,
)
from app.incidents.schemas.service_registry import (
    ServiceCreate,
    ServiceDependenciesResponse,
    ServiceDependencyCreate,
    ServiceDependencySchema,
    ServiceSchema,
    ServiceUpdate,
)
from app.incidents.service_registry import (
    ServiceRegistryService,
)

INCIDENTS_CREATED_TOTAL = Counter(
    "sentinelops_incidents_created_total",
    "Total authoritative incidents created from correlated candidates.",
    ["severity"],
)
CANDIDATES_PROCESSED_TOTAL = Counter(
    "sentinelops_incident_candidates_processed_total",
    "Total Phase 03 candidates processed by outcome.",
    ["action"],
)
EVIDENCE_STORED_TOTAL = Counter(
    "sentinelops_incident_evidence_stored_total",
    "Total deduplicated evidence items persisted.",
    ["evidence_type"],
)
CANDIDATE_INGEST_LATENCY_SECONDS = Histogram(
    "sentinelops_incident_candidate_ingest_seconds",
    "End-to-end transaction latency for candidate-to-incident persistence.",
)


class DatabaseUnavailableError(RuntimeError):
    """Raised when the configured database cannot complete an atomic operation."""


@dataclass(slots=True)
class IncidentServiceStats:
    """In-process Phase 04 operational counters."""

    candidates_processed: int = 0
    incidents_created: int = 0
    candidates_merged: int = 0
    duplicates_suppressed: int = 0
    evidence_items_stored: int = 0
    invalid_transitions_rejected: int = 0


class IncidentService:
    """Authoritative incident manager converting candidates into persistent lifecycle records."""

    def __init__(
        self,
        settings: Settings,
        *,
        engine: Engine | None = None,
        create_schema_on_startup: bool = False,
    ) -> None:
        self.settings = settings
        self.engine: Engine = engine or build_engine(settings)
        self.session_factory: sessionmaker[Session] = build_session_factory(self.engine)
        self.repo = IncidentRepository()
        self.evidence = EvidenceService()
        self.registry = ServiceRegistryService()
        self.stats = IncidentServiceStats()
        self._create_schema_on_startup = create_schema_on_startup
        self._db_ready = False
        self._seq_lock = threading.Lock()
        self._last_incident_seq: int = 0

    def _allocate_next_incident_number(self, session: Session, bump: int = 0) -> str:
        """Allocate a sequential incident number via PostgreSQL SEQUENCE or thread-safe SQLite guard."""
        bind = session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            try:
                with session.begin_nested():
                    seq_val = session.scalar(text("SELECT nextval('incident_number_seq')"))
                if seq_val is not None:
                    return f"INC-{int(seq_val):06d}"
            except SQLAlchemyError:
                pass
        with self._seq_lock:
            latest = self.repo.next_incident_number(session)
            try:
                db_next = int(latest.split("-")[-1])
            except ValueError:
                db_next = 1
            seq = max(db_next, self._last_incident_seq + 1) + bump
            self._last_incident_seq = seq
            return f"INC-{seq:06d}"

    def initialize_schema_and_seed(self) -> bool:
        """Optionally initialize schema (SQLite tests) and seed default topology safely."""
        try:
            if self._create_schema_on_startup or str(self.engine.url).startswith("sqlite"):
                Base.metadata.create_all(self.engine)
            with transaction_scope(self.session_factory) as session:
                session.execute(text("SELECT 1"))
                if self.settings.incident_auto_seed_services:
                    self.registry.seed_default_topology(session)
            self._db_ready = True
            return True
        except SQLAlchemyError:
            self._db_ready = False
            return False

    def is_database_reachable(self) -> bool:
        """Probe PostgreSQL / SQLite readiness cleanly."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            self._db_ready = True
            return True
        except SQLAlchemyError:
            self._db_ready = False
            return False

    def process_candidate(
        self,
        candidate: CorrelatedIncidentCandidate,
        *,
        actor: str = "incident-manager",
    ) -> CandidateIngestResponse:
        """Transaction-safely convert, merge, or deduplicate a Phase 03 candidate."""
        t0 = time.perf_counter()
        self.stats.candidates_processed += 1
        fp, fp_meta = compute_incident_fingerprint(candidate)
        symptom_family = str(fp_meta["symptom_family"])
        primary_service = str(fp_meta["primary_service"])
        now = datetime.now(UTC)

        max_attempts = 6
        for attempt in range(max_attempts):
            created_flag = False
            merged_flag = False
            evidence_added_items: list[EvidenceRecord] = []
            try:
                with transaction_scope(self.session_factory) as session:
                    # 1. Exact candidate_id idempotency check
                    existing_link = self.repo.find_link_by_candidate_id(session, candidate.candidate_id)
                    if existing_link is not None:
                        inc = self.repo.get_incident(session, existing_link.incident_id)
                        self.stats.duplicates_suppressed += 1
                        CANDIDATES_PROCESSED_TOTAL.labels(action="duplicate_suppressed").inc()
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                        CANDIDATE_INGEST_LATENCY_SECONDS.observe(lat_ms / 1000.0)
                        return CandidateIngestResponse(
                            candidate_id=candidate.candidate_id,
                            action="duplicate_suppressed",
                            incident_id=inc.id,
                            incident_number=inc.incident_number,
                            status=inc.status,
                            severity=inc.severity,
                            evidence_added=0,
                            latency_ms=lat_ms,
                        )

                    # 2. Look for eligible active or resolved matching incident
                    active = self.repo.find_active_incidents(
                        session,
                        primary_service=primary_service,
                        include_resolved=self.settings.incident_reopen_on_recurrence,
                    )
                    matched_incident: IncidentRecord | None = None
                    merge_reason = ""
                    for inc in active:
                        ok, reason = can_merge_candidate_into_incident(
                            candidate,
                            fp,
                            inc,
                            merge_window_seconds=self.settings.incident_merge_window_seconds,
                        )
                        if ok:
                            matched_incident = inc
                            merge_reason = reason
                            break

                    action_taken: str = "created"
                    if matched_incident is None:
                        inc_number = self._allocate_next_incident_number(session, bump=attempt)
                        title = (
                            f"[{candidate.severity}] {primary_service}: "
                            f"{', '.join(candidate.probable_symptoms[:3]) or 'Detected anomaly'}"
                        )
                        desc = (
                            f"Authoritative incident created from candidate {candidate.candidate_id}. "
                            f"Correlation reasons: {'; '.join(candidate.correlation_reasons[:4])}."
                        )
                        matched_incident = IncidentRecord(
                            incident_number=inc_number,
                            fingerprint=fp,
                            title=title[:256],
                            description=desc,
                            status="OPEN",
                            severity=candidate.severity,
                            confidence=float(candidate.confidence),
                            primary_service=primary_service,
                            affected_services=sorted(set(candidate.affected_services) or {primary_service}),
                            first_seen_at=ensure_utc(candidate.first_seen) or now,
                            last_seen_at=ensure_utc(candidate.last_seen) or now,
                            source_candidate_id=candidate.candidate_id,
                            occurrence_count=1,
                            metadata_json={
                                "symptom_family": symptom_family,
                                "trace_ids": fp_meta.get("trace_ids", []),
                                "hosts": fp_meta.get("hosts", []),
                                "probable_symptoms": list(candidate.probable_symptoms),
                            },
                        )
                        session.add(matched_incident)
                        session.flush()

                        self.repo.append_event(
                            session,
                            incident_id=matched_incident.id,
                            event_type="INCIDENT_CREATED",
                            previous_value=None,
                            new_value="OPEN",
                            actor=actor,
                            reason=f"Created from correlated candidate {candidate.candidate_id}",
                            timestamp=ensure_utc(candidate.first_seen) or now,
                            metadata={"candidate_id": candidate.candidate_id, "severity": candidate.severity},
                        )
                        created_flag = True
                        action_taken = "created"
                    else:
                        # Merge candidate into existing incident or reopen RESOLVED recurrence
                        if matched_incident.status == "RESOLVED" and self.settings.incident_reopen_on_recurrence:
                            prev_status = matched_incident.status
                            matched_incident.status = "REOPENED"
                            self.repo.append_event(
                                session,
                                incident_id=matched_incident.id,
                                event_type="INCIDENT_REOPENED",
                                previous_value=prev_status,
                                new_value="REOPENED",
                                actor=actor,
                                reason=f"Reopened automatically on matching recurrence ({candidate.candidate_id})",
                                timestamp=now,
                                metadata={"candidate_id": candidate.candidate_id, "merge_reason": merge_reason},
                            )
                            action_taken = "reopened"
                        else:
                            action_taken = "merged"
                            merged_flag = True

                        # Update timestamps, affected services, severity escalation, confidence & metadata
                        cand_first = ensure_utc(candidate.first_seen) or now
                        cand_last = ensure_utc(candidate.last_seen) or now
                        existing_first = ensure_utc(matched_incident.first_seen_at)
                        existing_last = ensure_utc(matched_incident.last_seen_at)
                        if existing_first is None or cand_first < existing_first:
                            matched_incident.first_seen_at = cand_first
                        if existing_last is None or cand_last > existing_last:
                            matched_incident.last_seen_at = cand_last

                        matched_incident.occurrence_count += 1
                        matched_incident.confidence = max(
                            float(matched_incident.confidence), float(candidate.confidence)
                        )

                        old_svcs = set(matched_incident.affected_services or [])
                        new_svcs = old_svcs | set(candidate.affected_services or [select_primary_service(candidate)])
                        if new_svcs != old_svcs:
                            matched_incident.affected_services = sorted(new_svcs)
                            self.repo.append_event(
                                session,
                                incident_id=matched_incident.id,
                                event_type="SERVICE_ASSOCIATION_CHANGED",
                                previous_value=",".join(sorted(old_svcs)),
                                new_value=",".join(sorted(new_svcs)),
                                actor=actor,
                                reason=f"Candidate {candidate.candidate_id} added affected services",
                                timestamp=now,
                            )

                        escalated: SeverityLevel = max_severity([matched_incident.severity, candidate.severity])  # type: ignore[list-item]
                        if escalated != matched_incident.severity:
                            prev_sev = matched_incident.severity
                            matched_incident.severity = escalated
                            self.repo.append_event(
                                session,
                                incident_id=matched_incident.id,
                                event_type="SEVERITY_CHANGED",
                                previous_value=prev_sev,
                                new_value=escalated,
                                actor=actor,
                                reason=f"Escalated by candidate {candidate.candidate_id} ({merge_reason})",
                                timestamp=now,
                            )

                        # Keep trace_ids updated for downstream correlation
                        merged_meta = dict(matched_incident.metadata_json or {})
                        existing_traces = set(merged_meta.get("trace_ids", []))
                        existing_traces.update(fp_meta.get("trace_ids", []))
                        merged_meta["trace_ids"] = sorted(existing_traces)[:20]
                        matched_incident.metadata_json = merged_meta

                        self.repo.append_event(
                            session,
                            incident_id=matched_incident.id,
                            event_type="CANDIDATE_ATTACHED",
                            previous_value=str(matched_incident.occurrence_count - 1),
                            new_value=str(matched_incident.occurrence_count),
                            actor=actor,
                            reason=f"Attached related candidate {candidate.candidate_id}: {merge_reason}",
                            timestamp=now,
                            metadata={
                                "candidate_id": candidate.candidate_id,
                                "signal_count": len(candidate.detection_signals),
                            },
                        )

                    # 3. Record candidate link ledger (enforces DB uniqueness on candidate_id)
                    session.add(
                        IncidentCandidateLink(
                            incident_id=matched_incident.id,
                            candidate_id=candidate.candidate_id,
                            candidate_fingerprint=fp,
                            candidate_status=candidate.status,
                            signal_count=len(candidate.detection_signals),
                            received_at=now,
                            payload_summary={
                                "probable_symptoms": list(candidate.probable_symptoms),
                                "correlation_reasons": list(candidate.correlation_reasons),
                                "related_event_ids": list(candidate.related_event_ids)[:50],
                            },
                        )
                    )

                    # 4. Extract and attach deduplicated provenance-backed evidence
                    evidence_added_items = self.evidence.attach_candidate_evidence(session, matched_incident, candidate)
                    if evidence_added_items:
                        self.repo.append_event(
                            session,
                            incident_id=matched_incident.id,
                            event_type="EVIDENCE_ATTACHED",
                            previous_value=None,
                            new_value=str(len(evidence_added_items)),
                            actor=actor,
                            reason=(
                                f"Attached {len(evidence_added_items)} deduplicated evidence record(s) "
                                f"from {candidate.candidate_id}"
                            ),
                            timestamp=now,
                            metadata={"evidence_types": sorted({e.evidence_type for e in evidence_added_items})},
                        )

                    resp_inc_id = matched_incident.id
                    resp_inc_num = matched_incident.incident_number
                    resp_status = matched_incident.status
                    resp_sev = matched_incident.severity

                if created_flag:
                    self.stats.incidents_created += 1
                    INCIDENTS_CREATED_TOTAL.labels(severity=candidate.severity).inc()
                if merged_flag:
                    self.stats.candidates_merged += 1
                if evidence_added_items:
                    self.stats.evidence_items_stored += len(evidence_added_items)
                    for ev in evidence_added_items:
                        EVIDENCE_STORED_TOTAL.labels(evidence_type=ev.evidence_type).inc()

                CANDIDATES_PROCESSED_TOTAL.labels(action=action_taken).inc()
                lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                CANDIDATE_INGEST_LATENCY_SECONDS.observe(lat_ms / 1000.0)
                return CandidateIngestResponse(
                    candidate_id=candidate.candidate_id,
                    action=action_taken,
                    incident_id=resp_inc_id,
                    incident_number=resp_inc_num,
                    status=resp_status,
                    severity=resp_sev,
                    evidence_added=len(evidence_added_items),
                    latency_ms=lat_ms,
                )
            except IntegrityError as exc:
                # Check if concurrent duplicate delivery hit candidate_id UNIQUE constraint cleanly
                with transaction_scope(self.session_factory) as session:
                    link = self.repo.find_link_by_candidate_id(session, candidate.candidate_id)
                    if link is not None:
                        inc = self.repo.get_incident(session, link.incident_id)
                        self.stats.duplicates_suppressed += 1
                        CANDIDATES_PROCESSED_TOTAL.labels(action="duplicate_suppressed").inc()
                        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                        return CandidateIngestResponse(
                            candidate_id=candidate.candidate_id,
                            action="duplicate_suppressed",
                            incident_id=inc.id,
                            incident_number=inc.incident_number,
                            status=inc.status,
                            severity=inc.severity,
                            evidence_added=0,
                            latency_ms=lat_ms,
                        )
                if attempt + 1 >= max_attempts:
                    raise DatabaseUnavailableError(
                        f"Database integrity contention processing candidate {candidate.candidate_id}: {exc}"
                    ) from exc
                time.sleep(0.002 * (attempt + 1))
            except SQLAlchemyError as exc:
                raise DatabaseUnavailableError(
                    f"Database failure processing candidate {candidate.candidate_id}: {exc}"
                ) from exc
        raise DatabaseUnavailableError(f"Exhausted retries processing candidate {candidate.candidate_id}")

    def transition_incident(
        self,
        identifier: str,
        target_status: IncidentStatus,
        req: TransitionRequest,
    ) -> IncidentSummary:
        """Apply a validated lifecycle transition with append-only audit persistence."""
        now = datetime.now(UTC)
        try:
            with transaction_scope(self.session_factory) as session:
                inc = self.repo.get_incident(session, identifier)
                current: IncidentStatus = inc.status  # type: ignore[assignment]
                try:
                    validate_transition(current, target_status)
                except InvalidTransitionError:
                    self.stats.invalid_transitions_rejected += 1
                    raise

                inc.status = target_status
                if target_status == "ACKNOWLEDGED" and inc.acknowledged_at is None:
                    inc.acknowledged_at = now
                elif target_status == "RESOLVED":
                    inc.resolved_at = now
                elif target_status == "CLOSED":
                    inc.closed_at = now

                self.repo.append_event(
                    session,
                    incident_id=inc.id,
                    event_type=event_type_for_status(target_status),
                    previous_value=current,
                    new_value=target_status,
                    actor=req.actor,
                    reason=req.reason,
                    timestamp=now,
                    metadata=req.metadata,
                )
                session.flush()
                return IncidentSummary.model_validate(inc)
        except (IncidentNotFoundError, InvalidTransitionError):
            raise
        except SQLAlchemyError as exc:
            raise DatabaseUnavailableError(f"Database error transitioning incident {identifier}: {exc}") from exc

    def change_severity(self, identifier: str, req: SeverityChangeRequest) -> IncidentSummary:
        """Update incident severity with a recorded reason and timeline entry."""
        now = datetime.now(UTC)
        try:
            with transaction_scope(self.session_factory) as session:
                inc = self.repo.get_incident(session, identifier)
                prev = inc.severity
                if prev == req.severity:
                    return IncidentSummary.model_validate(inc)
                inc.severity = req.severity
                self.repo.append_event(
                    session,
                    incident_id=inc.id,
                    event_type="SEVERITY_CHANGED",
                    previous_value=prev,
                    new_value=req.severity,
                    actor=req.actor,
                    reason=req.reason,
                    timestamp=now,
                    metadata=req.metadata,
                )
                session.flush()
                return IncidentSummary.model_validate(inc)
        except IncidentNotFoundError:
            raise
        except SQLAlchemyError as exc:
            raise DatabaseUnavailableError(f"Database error updating severity for {identifier}: {exc}") from exc

    def get_incident_detail(self, identifier: str) -> IncidentDetail:
        """Retrieve incident metadata along with linked candidates and counts."""
        with transaction_scope(self.session_factory) as session:
            inc = self.repo.get_incident(session, identifier)
            cids, ev_cnt, tl_cnt = self.repo.count_links_and_evidence(session, inc.id)
            summary = IncidentSummary.model_validate(inc)
            return IncidentDetail(
                **summary.model_dump(),
                candidate_ids=cids,
                evidence_count=ev_cnt,
                timeline_count=tl_cnt,
            )

    def list_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        service: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedIncidentsResponse:
        with transaction_scope(self.session_factory) as session:
            total, rows = self.repo.list_incidents(
                session,
                status=status,
                severity=severity,
                service=service,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                offset=offset,
            )
            next_off = offset + len(rows) if (offset + len(rows)) < total else None
            return PaginatedIncidentsResponse(
                total=total,
                count=len(rows),
                next_offset=next_off,
                incidents=[IncidentSummary.model_validate(r) for r in rows],
            )

    def get_timeline(
        self,
        identifier: str,
        *,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> PaginatedTimelineResponse:
        with transaction_scope(self.session_factory) as session:
            inc = self.repo.get_incident(session, identifier)
            total, rows = self.repo.list_timeline(session, inc.id, event_type=event_type, limit=limit, offset=offset)
            return PaginatedTimelineResponse(
                incident_id=inc.id,
                total=total,
                count=len(rows),
                events=[IncidentEventSchema.model_validate(r) for r in rows],
            )

    def get_evidence(
        self,
        identifier: str,
        *,
        evidence_type: str | None = None,
        service_name: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> PaginatedEvidenceResponse:
        with transaction_scope(self.session_factory) as session:
            inc = self.repo.get_incident(session, identifier)
            total, rows = self.evidence.list_evidence(
                session,
                inc.id,
                evidence_type=evidence_type,
                service_name=service_name,
                limit=limit,
                offset=offset,
            )
            return PaginatedEvidenceResponse(
                incident_id=inc.id,
                total=total,
                count=len(rows),
                evidence=[EvidenceSchema.model_validate(r) for r in rows],
            )

    def get_signals_evidence(
        self,
        identifier: str,
        *,
        service_name: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> PaginatedEvidenceResponse:
        """Retrieve detection signal-derived evidence items chronologically."""
        with transaction_scope(self.session_factory) as session:
            inc = self.repo.get_incident(session, identifier)
            stmt = select(EvidenceRecord).where(
                EvidenceRecord.incident_id == inc.id,
                EvidenceRecord.source_signal_id.is_not(None),
            )
            if service_name:
                stmt = stmt.where(EvidenceRecord.service_name == service_name)
            rows = list(session.scalars(stmt.order_by(EvidenceRecord.timestamp.asc())).all())
            sliced = rows[offset : offset + limit]
            return PaginatedEvidenceResponse(
                incident_id=inc.id,
                total=len(rows),
                count=len(sliced),
                evidence=[EvidenceSchema.model_validate(r) for r in sliced],
            )

    def list_services(self, *, limit: int = 100, offset: int = 0) -> tuple[int, list[ServiceSchema]]:
        with transaction_scope(self.session_factory) as session:
            total, rows = self.registry.list_services(session, limit=limit, offset=offset)
            return total, [ServiceSchema.model_validate(r) for r in rows]

    def get_service(self, identifier: str) -> ServiceSchema:
        with transaction_scope(self.session_factory) as session:
            return ServiceSchema.model_validate(self.registry.resolve_service(session, identifier))

    def create_service(self, req: ServiceCreate) -> ServiceSchema:
        with transaction_scope(self.session_factory) as session:
            return ServiceSchema.model_validate(self.registry.create_service(session, req))

    def update_service(self, identifier: str, req: ServiceUpdate) -> ServiceSchema:
        with transaction_scope(self.session_factory) as session:
            return ServiceSchema.model_validate(self.registry.update_service(session, identifier, req))

    def get_service_dependencies(self, identifier: str) -> ServiceDependenciesResponse:
        with transaction_scope(self.session_factory) as session:
            return self.registry.get_dependencies(session, identifier)

    def add_service_dependency(self, identifier: str, req: ServiceDependencyCreate) -> ServiceDependencySchema:
        with transaction_scope(self.session_factory) as session:
            return self.registry.add_dependency(session, identifier, req)

    def get_statistics(self, *, transport_mode: str = "unknown") -> IncidentStatistics:
        by_status: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        total_incidents = 0
        try:
            with transaction_scope(self.session_factory) as session:
                rows = list(session.scalars(select(IncidentRecord)).all())
                total_incidents = len(rows)
                for r in rows:
                    by_status[r.status] = by_status.get(r.status, 0) + 1
                    by_severity[r.severity] = by_severity.get(r.severity, 0) + 1
        except SQLAlchemyError:
            pass
        return IncidentStatistics(
            total_incidents=total_incidents,
            by_status=by_status,
            by_severity=by_severity,
            candidates_processed=self.stats.candidates_processed,
            incidents_created=self.stats.incidents_created,
            candidates_merged=self.stats.candidates_merged,
            duplicates_suppressed=self.stats.duplicates_suppressed,
            evidence_items_stored=self.stats.evidence_items_stored,
            invalid_transitions_rejected=self.stats.invalid_transitions_rejected,
            transport_mode=transport_mode,
        )

    def health(self) -> dict[str, Any]:
        reachable = self.is_database_reachable()
        return {
            "status": "ok" if reachable else "degraded",
            "database_reachable": reachable,
            "dialect": str(self.engine.dialect.name),
            "incidents_created": self.stats.incidents_created,
        }
