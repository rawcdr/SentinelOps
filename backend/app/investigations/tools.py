"""Controlled read-only investigation tools retrieving real Phase 04 & telemetry data."""

import re
import time
from collections.abc import Callable
from typing import Any

from prometheus_client import Histogram
from sqlalchemy import select

from app.database.session import transaction_scope
from app.incidents.incident_service import IncidentService
from app.incidents.models import EvidenceRecord, IncidentRecord
from app.incidents.repository import IncidentNotFoundError
from app.incidents.service_registry import ServiceNotFoundError
from app.investigations.models import InvestigationRecord
from app.investigations.rag import IncidentKnowledgeBase

TOOL_LATENCY_SECONDS = Histogram(
    "sentinelops_investigation_tool_call_seconds",
    "Latency of read-only agent investigation tool invocations.",
    ["tool_name"],
)

_INJECTION_PATTERNS = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|system\s*:|assistant\s*:|<\|im_start\|>|execute\s+shell)"
)


def sanitize_untrusted_text(text: str, *, max_len: int = 500) -> str:
    """Delimit and strip suspicious instruction patterns from untrusted telemetry strings."""
    cleaned = _INJECTION_PATTERNS.sub("[REDACTED_DIRECTIVE]", text or "")
    cleaned = cleaned.replace("\x00", "").strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return f"[UNTRUSTED_DATA]{cleaned}[/UNTRUSTED_DATA]"


class InvestigationToolBelt:
    """Typed, read-only toolset grounded in real Phase 04 & historical incident records."""

    def __init__(
        self,
        incident_service: IncidentService,
        *,
        max_results: int = 50,
        knowledge_base: IncidentKnowledgeBase | None = None,
    ) -> None:
        self.incident_service = incident_service
        self.max_results = max(5, min(max_results, 100))
        settings = incident_service.settings
        self.knowledge_base = knowledge_base or IncidentKnowledgeBase(
            incident_service.session_factory,
            qdrant_url=settings.qdrant_url if settings.rag_enabled else None,
            qdrant_collection=settings.qdrant_collection,
        )

    def invoke(
        self,
        tool_name: str,
        fn: Callable[..., dict[str, Any]],
        *,
        cache: dict[str, Any] | None = None,
        cache_key: str | None = None,
        **kwargs: Any,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Invoke a read-only tool cleanly, returning (result, tool_call_audit_entry)."""
        if cache is not None and cache_key and cache_key in cache:
            cached = cache[cache_key]
            return cached, {
                "tool_name": tool_name,
                "duration_ms": 0.0,
                "success": True,
                "cache_hit": True,
                "returned_count": int(cached.get("count", 1)),
            }

        t0 = time.perf_counter()
        success = True
        err_msg: str | None = None
        try:
            res = fn(**kwargs)
        except Exception as exc:
            success = False
            err_msg = str(exc)
            res = {"available": False, "error": err_msg, "count": 0, "items": []}
        dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        TOOL_LATENCY_SECONDS.labels(tool_name=tool_name).observe(dur_ms / 1000.0)
        if cache is not None and cache_key and success:
            cache[cache_key] = res
        return res, {
            "tool_name": tool_name,
            "duration_ms": dur_ms,
            "success": success,
            "cache_hit": False,
            "returned_count": int(res.get("count", 1 if res.get("available", True) else 0)),
            "error": err_msg,
        }

    def get_incident_details(self, incident_id: str) -> dict[str, Any]:
        try:
            detail = self.incident_service.get_incident_detail(incident_id)
        except IncidentNotFoundError:
            return {"available": False, "reason": f"Incident {incident_id} not found", "count": 0}
        return {
            "available": True,
            "count": 1,
            "incident_id": detail.id,
            "incident_number": detail.incident_number,
            "title": sanitize_untrusted_text(detail.title, max_len=240),
            "description": sanitize_untrusted_text(detail.description, max_len=400),
            "status": detail.status,
            "severity": detail.severity,
            "confidence": detail.confidence,
            "primary_service": detail.primary_service,
            "affected_services": list(detail.affected_services),
            "occurrence_count": detail.occurrence_count,
            "first_seen_at": detail.first_seen_at.isoformat(),
            "last_seen_at": detail.last_seen_at.isoformat(),
            "evidence_count": detail.evidence_count,
            "timeline_count": detail.timeline_count,
        }

    def get_incident_timeline(self, incident_id: str, limit: int = 50) -> dict[str, Any]:
        capped = min(max(1, limit), self.max_results)
        try:
            page = self.incident_service.get_timeline(incident_id, limit=capped)
        except IncidentNotFoundError:
            return {"available": False, "count": 0, "items": []}
        items = [
            {
                "event_id": ev.id,
                "event_type": ev.event_type,
                "previous_value": ev.previous_value,
                "new_value": ev.new_value,
                "actor": ev.actor,
                "reason": sanitize_untrusted_text(ev.reason, max_len=300),
                "timestamp": ev.timestamp.isoformat(),
            }
            for ev in page.events
        ]
        return {"available": True, "count": len(items), "total": page.total, "items": items}

    def get_incident_evidence(
        self,
        incident_id: str,
        *,
        evidence_type: str | None = None,
        service_name: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        capped = min(max(1, limit), self.max_results)
        try:
            page = self.incident_service.get_evidence(
                incident_id,
                evidence_type=evidence_type,
                service_name=service_name,
                limit=capped,
            )
        except IncidentNotFoundError:
            return {"available": False, "count": 0, "items": []}
        items = [
            {
                "evidence_id": ev.id,
                "evidence_type": ev.evidence_type,
                "source_event_id": ev.source_event_id,
                "source_signal_id": ev.source_signal_id,
                "service_name": ev.service_name,
                "timestamp": ev.timestamp.isoformat(),
                "summary": sanitize_untrusted_text(ev.summary, max_len=300),
                "structured_payload": ev.structured_payload,
                "provenance": ev.provenance,
            }
            for ev in page.evidence
        ]
        return {"available": True, "count": len(items), "total": page.total, "items": items}

    def get_service_details(self, service_name_or_id: str) -> dict[str, Any]:
        try:
            svc = self.incident_service.get_service(service_name_or_id)
        except ServiceNotFoundError:
            return {"available": False, "reason": f"Service '{service_name_or_id}' not registered", "count": 0}
        return {
            "available": True,
            "count": 1,
            "id": svc.id,
            "service_name": svc.service_name,
            "owner": svc.owner,
            "team": svc.team,
            "environment": svc.environment,
            "criticality": svc.criticality,
            "criticality_weight": svc.criticality_weight,
        }

    def get_service_dependencies(self, service_name_or_id: str) -> dict[str, Any]:
        try:
            deps = self.incident_service.get_service_dependencies(service_name_or_id)
        except ServiceNotFoundError:
            return {
                "available": False,
                "reason": f"No dependency topology recorded for '{service_name_or_id}'",
                "count": 0,
                "upstream": [],
                "downstream": [],
            }
        up = [
            {"source": e.source_service_name, "target": e.target_service_name, "type": e.dependency_type}
            for e in deps.upstream
        ]
        down = [
            {"source": e.source_service_name, "target": e.target_service_name, "type": e.dependency_type}
            for e in deps.downstream
        ]
        return {"available": True, "count": len(up) + len(down), "upstream": up, "downstream": down}

    def query_metric_history(
        self, incident_id: str, *, service_name: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        """Return persisted metric anomaly & service health evidence without fabricating time series."""
        metrics_res = self.get_incident_evidence(
            incident_id, evidence_type="metric_anomaly", service_name=service_name, limit=limit
        )
        health_res = self.get_incident_evidence(
            incident_id, evidence_type="service_health_change", service_name=service_name, limit=limit
        )
        combined = (metrics_res.get("items", []) + health_res.get("items", []))[: min(limit, self.max_results)]
        if not combined:
            return {
                "available": False,
                "count": 0,
                "items": [],
                "limitation": "No persisted metric anomaly evidence stored for this incident.",
            }
        return {"available": True, "count": len(combined), "items": combined}

    def search_related_logs(
        self,
        incident_id: str,
        *,
        service_name: str | None = None,
        keyword: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        logs_res = self.get_incident_evidence(
            incident_id, evidence_type="log_anomaly", service_name=service_name, limit=limit
        )
        items = logs_res.get("items", [])
        if keyword:
            kw = keyword.lower()
            items = [it for it in items if kw in str(it.get("summary", "")).lower()]
        if not items:
            return {
                "available": False,
                "count": 0,
                "items": [],
                "limitation": "No persisted log anomaly evidence stored for this incident.",
            }
        return {"available": True, "count": len(items), "items": items[: min(limit, self.max_results)]}

    def retrieve_trace_details(
        self, incident_id: str, *, service_name: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        traces_res = self.get_incident_evidence(
            incident_id, evidence_type="trace_latency_anomaly", service_name=service_name, limit=limit
        )
        items = traces_res.get("items", [])
        if not items:
            return {
                "available": False,
                "count": 0,
                "items": [],
                "limitation": "No persisted distributed trace evidence stored for this incident.",
            }
        return {"available": True, "count": len(items), "items": items}

    def get_related_incidents(self, incident_id: str, limit: int = 10) -> dict[str, Any]:
        capped = min(max(1, limit), 25)
        try:
            current = self.incident_service.get_incident_detail(incident_id)
        except IncidentNotFoundError:
            return {"available": False, "count": 0, "items": []}
        curr_svcs = set(current.affected_services or [current.primary_service])
        with transaction_scope(self.incident_service.session_factory) as session:
            rows = list(
                session.scalars(
                    select(IncidentRecord)
                    .where(IncidentRecord.id != current.id)
                    .order_by(IncidentRecord.last_seen_at.desc())
                    .limit(100)
                ).all()
            )
            related: list[dict[str, Any]] = []
            for row in rows:
                row_svcs = set(row.affected_services or [row.primary_service])
                overlap = sorted(curr_svcs & row_svcs)
                if overlap:
                    related.append(
                        {
                            "incident_id": row.id,
                            "incident_number": row.incident_number,
                            "primary_service": row.primary_service,
                            "overlapping_services": overlap,
                            "status": row.status,
                            "severity": row.severity,
                            "symptom_family": row.metadata_json.get("symptom_family"),
                            "last_seen_at": row.last_seen_at.isoformat(),
                        }
                    )
                if len(related) >= capped:
                    break
        return {"available": bool(related), "count": len(related), "items": related}

    def compare_historical_incidents(self, incident_id: str, limit: int = 10) -> dict[str, Any]:
        """Compare against prior incidents while separating verified RCA vs unverified AI hypotheses."""
        rel = self.get_related_incidents(incident_id, limit=limit)
        items = rel.get("items", [])
        if not items:
            return {"available": False, "count": 0, "items": []}

        enriched: list[dict[str, Any]] = []
        with transaction_scope(self.incident_service.session_factory) as session:
            for item in items:
                hist_id = item["incident_id"]
                inc_row = session.scalar(select(IncidentRecord).where(IncidentRecord.id == hist_id))
                inv_row = session.scalar(
                    select(InvestigationRecord)
                    .where(InvestigationRecord.incident_id == hist_id)
                    .order_by(InvestigationRecord.created_at.desc())
                )
                ev_types = sorted(
                    set(
                        session.scalars(
                            select(EvidenceRecord.evidence_type).where(EvidenceRecord.incident_id == hist_id)
                        ).all()
                    )
                )
                verified_rca = (inc_row.metadata_json or {}).get("verified_root_cause") if inc_row else None
                if verified_rca:
                    label_status = "VERIFIED_HISTORICAL_ROOT_CAUSE"
                    finding = str(verified_rca)
                elif inv_row and inv_row.selected_root_cause:
                    label_status = "AI_HYPOTHESIS_UNVERIFIED"
                    finding = str(inv_row.selected_root_cause.get("root_cause_description", ""))
                else:
                    label_status = (
                        "UNRESOLVED_INCIDENT" if item["status"] not in {"RESOLVED", "CLOSED"} else "NO_RECORDED_RCA"
                    )
                    finding = None
                enriched.append(
                    {
                        **item,
                        "root_cause_classification": label_status,
                        "historical_finding": finding,
                        "evidence_modalities": ev_types,
                    }
                )
        return {"available": True, "count": len(enriched), "items": enriched}

    def search_similar_incidents(
        self,
        incident_id: str,
        *,
        query_text: str = "",
        limit: int = 5,
    ) -> dict[str, Any]:
        """Search semantically similar historical incidents via local TF-IDF or Qdrant (advisory only)."""
        try:
            detail = self.incident_service.get_incident_detail(incident_id)
            svcs = " ".join(detail.affected_services or [])
            effective_query = (
                query_text.strip() or f"{detail.primary_service} {svcs} {detail.title} {detail.description}"
            )
            exclude_id = detail.id
        except IncidentNotFoundError:
            effective_query = query_text.strip()
            exclude_id = None
        return self.knowledge_base.search_similar(
            query_text=effective_query,
            exclude_incident_id=exclude_id,
            limit=limit,
        )
