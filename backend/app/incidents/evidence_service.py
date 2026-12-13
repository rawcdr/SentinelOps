"""Evidence Intelligence: extracts deduplicated, provenance-backed evidence records."""

import hashlib
import json
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.database.base import ensure_utc
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.models import EvidenceRecord, IncidentRecord, ServiceDependencyRecord, ServiceRecord


def _classify_signal_evidence_type(signal: DetectionSignal) -> str:
    """Map DetectionSignal detector/anomaly attributes into canonical Phase 04 evidence_type."""
    if signal.anomaly_type == "service_unavailable":
        return "service_health_change"
    if signal.detector_type == "log" or signal.anomaly_type.startswith("log_"):
        return "log_anomaly"
    if signal.detector_type == "trace" or signal.anomaly_type.startswith("trace_"):
        return "trace_latency_anomaly"
    if signal.detector_type in {"rule", "statistical", "ml"}:
        return "metric_anomaly"
    return "detection_signal"


def _build_dedup_key(
    *,
    evidence_type: str,
    source_signal_id: str | None,
    source_event_id: str | None,
    service_name: str | None,
    raw_key: str,
) -> str:
    raw = f"{evidence_type}|{source_signal_id or ''}|{source_event_id or ''}|{service_name or ''}|{raw_key}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


class EvidenceService:
    """Associates structured telemetry/signal/dependency evidence with incidents without duplication."""

    def attach_candidate_evidence(
        self,
        session: Session,
        incident: IncidentRecord,
        candidate: CorrelatedIncidentCandidate,
    ) -> list[EvidenceRecord]:
        """Extract and insert deduplicated signal and service-dependency evidence inside ``session``."""
        existing_keys = set(
            session.scalars(select(EvidenceRecord.dedup_key).where(EvidenceRecord.incident_id == incident.id)).all()
        )
        added: list[EvidenceRecord] = []

        # 1. Per-signal structured observations + factual provenance
        for sig in candidate.detection_signals:
            ev_type = _classify_signal_evidence_type(sig)
            dedup_key = _build_dedup_key(
                evidence_type=ev_type,
                source_signal_id=sig.signal_id,
                source_event_id=sig.event_id,
                service_name=sig.service_name,
                raw_key=f"{sig.detector_id}:{sig.anomaly_type}",
            )
            if dedup_key in existing_keys:
                continue
            existing_keys.add(dedup_key)

            rec = EvidenceRecord(
                incident_id=incident.id,
                evidence_type=ev_type,
                source_event_id=sig.event_id,
                source_signal_id=sig.signal_id,
                dedup_key=dedup_key,
                service_name=sig.service_name,
                timestamp=ensure_utc(sig.timestamp) or incident.last_seen_at,
                summary=sig.explanation,
                structured_payload={
                    "detector_id": sig.detector_id,
                    "detector_type": sig.detector_type,
                    "anomaly_type": sig.anomaly_type,
                    "severity": sig.severity,
                    "observed_value": sig.observed_value,
                    "expected_value": sig.expected_value,
                    "threshold": sig.threshold,
                    "deviation": sig.deviation,
                    "confidence": sig.confidence,
                    "host": sig.host,
                    "resource_id": sig.resource_id,
                    "signal_metadata": sig.metadata,
                },
                provenance={
                    "source_dataset": sig.source_dataset,
                    "source_type": sig.source_type,
                    "source_event_id": sig.event_id,
                    "source_signal_id": sig.signal_id,
                    "evidence_ids": list(sig.evidence_ids),
                    "candidate_id": candidate.candidate_id,
                    "confidence_method": sig.metadata.get("confidence_method", "heuristic"),
                },
            )
            session.add(rec)
            added.append(rec)

        # 2. Service dependency context from persistent service registry
        dep_context = self._collect_dependency_context(session, candidate.affected_services)
        if dep_context["edges"]:
            edge_fingerprint = json.dumps(dep_context["edges"], sort_keys=True)
            dep_key = _build_dedup_key(
                evidence_type="service_dependency_context",
                source_signal_id=None,
                source_event_id=candidate.candidate_id,
                service_name=incident.primary_service,
                raw_key=edge_fingerprint,
            )
            if dep_key not in existing_keys:
                existing_keys.add(dep_key)
                dep_rec = EvidenceRecord(
                    incident_id=incident.id,
                    evidence_type="service_dependency_context",
                    source_event_id=candidate.candidate_id,
                    source_signal_id=None,
                    dedup_key=dep_key,
                    service_name=incident.primary_service,
                    timestamp=ensure_utc(candidate.last_seen) or incident.last_seen_at,
                    summary=(
                        f"Service dependency context across {', '.join(candidate.affected_services)}: "
                        f"{len(dep_context['edges'])} topological edge(s)."
                    ),
                    structured_payload=dep_context,
                    provenance={
                        "source_type": "service_registry",
                        "candidate_id": candidate.candidate_id,
                        "affected_services": list(candidate.affected_services),
                    },
                )
                session.add(dep_rec)
                added.append(dep_rec)

        return added

    def _collect_dependency_context(self, session: Session, affected_services: list[str]) -> dict[str, Any]:
        if not affected_services:
            return {"services": [], "edges": []}
        services = list(
            session.scalars(select(ServiceRecord).where(ServiceRecord.service_name.in_(affected_services))).all()
        )
        if not services:
            return {"services": [], "edges": []}
        service_ids = [s.id for s in services]
        id_to_name = {s.id: s.service_name for s in services}

        # Include directly adjacent upstream/downstream services too
        deps = list(
            session.scalars(
                select(ServiceDependencyRecord).where(
                    (ServiceDependencyRecord.source_service_id.in_(service_ids))
                    | (ServiceDependencyRecord.target_service_id.in_(service_ids))
                )
            ).all()
        )
        missing_ids = {d.source_service_id for d in deps} | {d.target_service_id for d in deps}
        missing_ids -= set(id_to_name.keys())
        if missing_ids:
            extra = session.scalars(select(ServiceRecord).where(ServiceRecord.id.in_(missing_ids))).all()
            for s in extra:
                id_to_name[s.id] = s.service_name

        edges = [
            {
                "source": id_to_name.get(d.source_service_id, d.source_service_id),
                "target": id_to_name.get(d.target_service_id, d.target_service_id),
                "dependency_type": d.dependency_type,
            }
            for d in deps
        ]
        return {
            "services": [
                {
                    "service_name": s.service_name,
                    "owner": s.owner,
                    "team": s.team,
                    "criticality": s.criticality,
                    "environment": s.environment,
                }
                for s in services
            ],
            "edges": sorted(edges, key=lambda e: (e["source"], e["target"], e["dependency_type"])),
        }

    def list_evidence(
        self,
        session: Session,
        incident_id: str,
        *,
        evidence_type: str | None = None,
        service_name: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[EvidenceRecord]]:
        """Retrieve incident evidence chronologically with optional type and service filters."""
        stmt: Select[tuple[EvidenceRecord]] = select(EvidenceRecord).where(EvidenceRecord.incident_id == incident_id)
        if evidence_type:
            stmt = stmt.where(EvidenceRecord.evidence_type == evidence_type)
        if service_name:
            stmt = stmt.where(EvidenceRecord.service_name == service_name)
        ordered = stmt.order_by(EvidenceRecord.timestamp.asc(), EvidenceRecord.created_at.asc())
        all_rows = list(session.scalars(ordered).all())
        return len(all_rows), all_rows[offset : offset + limit]
