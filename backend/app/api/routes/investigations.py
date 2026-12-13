"""FastAPI REST endpoints for Phase 05 Multi-Agent LangGraph Investigations."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.incidents.repository import IncidentNotFoundError
from app.investigations.schemas import (
    AgentExecutionSchema,
    InvestigationCreateRequest,
    InvestigationDetail,
    InvestigationGraphResponse,
    InvestigationResumeRequest,
    InvestigationStatus,
    InvestigationSummary,
    PaginatedInvestigationsResponse,
)
from app.investigations.service import (
    DuplicateActiveInvestigationError,
    InvestigationNotFoundError,
    InvestigationService,
)
from app.telemetry.ingestion.auth import verify_ingestion_auth

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


def get_investigation_service(request: Request) -> InvestigationService:
    """Retrieve lifecycle-managed InvestigationService from FastAPI app state."""
    return request.app.state.investigation_service  # type: ignore[no-any-return]


@router.get("/statistics", summary="Investigation engine statistics")
async def investigation_statistics(
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> dict[str, Any]:
    """Return cumulative investigation counts and model configuration."""
    return service.statistics()


@router.post(
    "/",
    response_model=InvestigationSummary,
    status_code=202,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Launch asynchronous LangGraph multi-agent investigation",
)
async def create_investigation(
    req: InvestigationCreateRequest,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> InvestigationSummary:
    """Validate incident ID, guard duplicates, and enqueue LangGraph investigation."""
    try:
        return await service.launch_investigation(req)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DuplicateActiveInvestigationError as exc:
        raise HTTPException(
            status_code=409,
            detail={"message": str(exc), "active_investigation_id": exc.existing_id},
        ) from exc


@router.get("/", response_model=PaginatedInvestigationsResponse, summary="List investigations")
async def list_investigations(
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
    incident_id: Annotated[str | None, Query()] = None,
    status: Annotated[InvestigationStatus | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedInvestigationsResponse:
    """List investigations filtered by incident_id or status."""
    return service.list_investigations(incident_id=incident_id, status=status, limit=limit, offset=offset)


@router.get("/{investigation_id}", response_model=InvestigationDetail, summary="Get investigation state")
async def get_investigation(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> InvestigationDetail:
    """Retrieve full investigation status, partial state snapshot, and report."""
    try:
        return service.get_investigation(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{investigation_id}/graph",
    response_model=InvestigationGraphResponse,
    summary="Get LangGraph topology and checkpoint metadata",
)
async def get_investigation_graph(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> InvestigationGraphResponse:
    """Return workflow Mermaid DAG, checkpoint count, and executed nodes."""
    try:
        return service.get_graph_info(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{investigation_id}/agents",
    response_model=list[AgentExecutionSchema],
    summary="Get agent execution audit history",
)
async def get_investigation_agents(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> list[AgentExecutionSchema]:
    """Return per-agent timings, tool calls, tokens, retries, and cited evidence IDs."""
    try:
        return service.get_agent_executions(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{investigation_id}/report", summary="Get investigation RCA report")
async def get_investigation_report(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> dict[str, Any]:
    """Return final report if completed, or structured partial snapshot while running."""
    try:
        detail = service.get_investigation(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if detail.final_report is not None:
        return detail.final_report
    return {
        "investigation_id": detail.id,
        "incident_id": detail.incident_id,
        "status": detail.status,
        "decision": detail.decision or "IN_PROGRESS",
        "partial_state": detail.state_snapshot,
    }


@router.post(
    "/{investigation_id}/resume",
    response_model=InvestigationSummary,
    status_code=202,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Resume interrupted/failed investigation from PostgreSQL checkpoint",
)
async def resume_investigation(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
    _req: InvestigationResumeRequest | None = None,
) -> InvestigationSummary:
    """Resume an investigation preserving prior checkpointed tool outputs."""
    try:
        return await service.resume_investigation(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{investigation_id}/cancel",
    response_model=InvestigationSummary,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Cancel an active investigation",
)
async def cancel_investigation(
    investigation_id: str,
    service: Annotated[InvestigationService, Depends(get_investigation_service)],
) -> InvestigationSummary:
    """Mark investigation CANCELLED preserving partial results."""
    try:
        return service.cancel_investigation(investigation_id)
    except InvestigationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
