"""FastAPI REST endpoints for Phase 04 incident lifecycle, timeline, and evidence."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import SeverityLevel
from app.incidents.incident_service import DatabaseUnavailableError, IncidentService
from app.incidents.lifecycle import InvalidTransitionError
from app.incidents.repository import IncidentNotFoundError
from app.incidents.schemas.evidence import PaginatedEvidenceResponse
from app.incidents.schemas.incident import (
    CandidateIngestResponse,
    IncidentDetail,
    IncidentStatistics,
    IncidentStatus,
    IncidentSummary,
    PaginatedIncidentsResponse,
    PaginatedTimelineResponse,
    SeverityChangeRequest,
    TransitionRequest,
)
from app.telemetry.ingestion.auth import enforce_payload_limits, verify_ingestion_auth

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


def get_incident_service(request: Request) -> IncidentService:
    """Retrieve lifecycle-managed IncidentService from FastAPI state."""
    return request.app.state.incident_service  # type: ignore[no-any-return]


@router.get("/health", summary="Incident manager and database health")
async def incident_health(
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> dict[str, Any]:
    """Return PostgreSQL/SQLite connectivity and incident counters."""
    return service.health()


@router.get("/statistics", response_model=IncidentStatistics, summary="Incident processing statistics")
async def incident_statistics(
    request: Request,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentStatistics:
    """Return candidate conversion, suppression, evidence, and lifecycle counts."""
    det_svc = getattr(request.app.state, "detection_service", None)
    mode = det_svc.publisher.transport_mode if det_svc is not None else "unknown"
    return service.get_statistics(transport_mode=mode)


@router.post(
    "/candidates",
    response_model=CandidateIngestResponse,
    status_code=202,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Convert or correlate a Phase 03 candidate into an authoritative incident",
)
async def ingest_candidate(
    candidate: CorrelatedIncidentCandidate,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> CandidateIngestResponse:
    """Controlled candidate-to-incident persistence preserving idempotency and evidence."""
    try:
        return service.process_candidate(candidate, actor="api-candidate-ingest")
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/", response_model=PaginatedIncidentsResponse, summary="Filter and list incidents")
async def list_incidents(
    service: Annotated[IncidentService, Depends(get_incident_service)],
    status: Annotated[IncidentStatus | None, Query()] = None,
    severity: Annotated[SeverityLevel | None, Query()] = None,
    service_name: Annotated[str | None, Query(alias="service")] = None,
    start_time: Annotated[datetime | None, Query()] = None,
    end_time: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    cursor: Annotated[int | None, Query(ge=0)] = None,
) -> PaginatedIncidentsResponse:
    """Filter incidents by status, severity, service, and time window with stable pagination."""
    effective_offset = cursor if cursor is not None else offset
    try:
        return service.list_incidents(
            status=status,
            severity=severity,
            service=service_name,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=effective_offset,
        )
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/{incident_id}", response_model=IncidentDetail, summary="Retrieve incident details")
async def get_incident(
    incident_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentDetail:
    """Retrieve one incident by UUID or INC-XXXXXX number."""
    try:
        return service.get_incident_detail(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{incident_id}/timeline",
    response_model=PaginatedTimelineResponse,
    summary="Retrieve append-only timeline",
)
async def get_incident_timeline(
    incident_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
    event_type: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedTimelineResponse:
    """Return chronological immutable timeline events for an incident."""
    try:
        return service.get_timeline(incident_id, event_type=event_type, limit=limit, offset=offset)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{incident_id}/evidence", response_model=PaginatedEvidenceResponse, summary="Retrieve incident evidence")
async def get_incident_evidence(
    incident_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
    evidence_type: Annotated[str | None, Query()] = None,
    service_name: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedEvidenceResponse:
    """Retrieve structured provenance-backed evidence chronologically."""
    try:
        return service.get_evidence(
            incident_id,
            evidence_type=evidence_type,
            service_name=service_name,
            limit=limit,
            offset=offset,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{incident_id}/signals",
    response_model=PaginatedEvidenceResponse,
    summary="Retrieve linked signal evidence",
)
async def get_incident_signals(
    incident_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
    service_name: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedEvidenceResponse:
    """Retrieve detection-signal-backed evidence items chronologically."""
    try:
        return service.get_signals_evidence(incident_id, service_name=service_name, limit=limit, offset=offset)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


def _apply_transition(
    service: IncidentService,
    incident_id: str,
    target_status: IncidentStatus,
    req: TransitionRequest,
) -> IncidentSummary:
    try:
        return service.transition_incident(incident_id, target_status, req)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post(
    "/{incident_id}/acknowledge",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Acknowledge an incident",
)
async def acknowledge_incident(
    incident_id: str,
    req: TransitionRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Transition OPEN or REOPENED incident to ACKNOWLEDGED."""
    return _apply_transition(service, incident_id, "ACKNOWLEDGED", req)


@router.post(
    "/{incident_id}/investigate",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Move incident to INVESTIGATING",
)
async def investigate_incident(
    incident_id: str,
    req: TransitionRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Transition eligible incident to INVESTIGATING."""
    return _apply_transition(service, incident_id, "INVESTIGATING", req)


@router.post(
    "/{incident_id}/resolve",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Resolve an incident",
)
async def resolve_incident(
    incident_id: str,
    req: TransitionRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Transition active incident to RESOLVED (keeping CLOSED distinct)."""
    return _apply_transition(service, incident_id, "RESOLVED", req)


@router.post(
    "/{incident_id}/close",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Close a resolved incident",
)
async def close_incident(
    incident_id: str,
    req: TransitionRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Transition RESOLVED incident to CLOSED."""
    return _apply_transition(service, incident_id, "CLOSED", req)


@router.post(
    "/{incident_id}/reopen",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Reopen a resolved or closed incident",
)
async def reopen_incident(
    incident_id: str,
    req: TransitionRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Transition RESOLVED or CLOSED incident to REOPENED."""
    return _apply_transition(service, incident_id, "REOPENED", req)


@router.post(
    "/{incident_id}/severity",
    response_model=IncidentSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Change incident severity with audit reason",
)
async def change_incident_severity(
    incident_id: str,
    req: SeverityChangeRequest,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> IncidentSummary:
    """Record a severity change on an incident."""
    try:
        return service.change_severity(incident_id, req)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DatabaseUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
