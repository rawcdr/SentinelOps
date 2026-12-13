"""FastAPI REST endpoints for Phase 04 persistent Service Registry & Dependencies."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.incidents.incident_service import IncidentService
from app.incidents.schemas.service_registry import (
    ServiceCreate,
    ServiceDependenciesResponse,
    ServiceDependencyCreate,
    ServiceDependencySchema,
    ServiceSchema,
    ServiceUpdate,
)
from app.incidents.service_registry import (
    DuplicateServiceError,
    InvalidDependencyError,
    ServiceNotFoundError,
)
from app.telemetry.ingestion.auth import verify_ingestion_auth

router = APIRouter(prefix="/api/v1/services", tags=["services"])


def get_incident_service(request: Request) -> IncidentService:
    """Retrieve lifecycle-managed IncidentService from FastAPI state."""
    return request.app.state.incident_service  # type: ignore[no-any-return]


@router.get("/", summary="List registered services")
async def list_services(
    service: Annotated[IncidentService, Depends(get_incident_service)],
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    """List persistent service registry entries."""
    total, items = service.list_services(limit=limit, offset=offset)
    return {
        "total": total,
        "count": len(items),
        "services": [s.model_dump(mode="json") for s in items],
    }


@router.get("/{service_id}", response_model=ServiceSchema, summary="Get service by ID or name")
async def get_service(
    service_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> ServiceSchema:
    """Retrieve service metadata, ownership, and criticality."""
    try:
        return service.get_service(service_id)
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/",
    response_model=ServiceSchema,
    status_code=201,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Register a new service",
)
async def create_service(
    req: ServiceCreate,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> ServiceSchema:
    """Create a new entry in the persistent service registry."""
    try:
        return service.create_service(req)
    except DuplicateServiceError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.patch(
    "/{service_id}",
    response_model=ServiceSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Update service metadata or ownership",
)
async def update_service(
    service_id: str,
    req: ServiceUpdate,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> ServiceSchema:
    """Update ownership, team, environment, or criticality for an existing service."""
    try:
        return service.update_service(service_id, req)
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{service_id}/dependencies",
    response_model=ServiceDependenciesResponse,
    summary="Get service dependencies",
)
async def get_service_dependencies(
    service_id: str,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> ServiceDependenciesResponse:
    """Return upstream and downstream dependency edges for ``service_id``."""
    try:
        return service.get_service_dependencies(service_id)
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{service_id}/dependencies",
    response_model=ServiceDependencySchema,
    status_code=201,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Create directed dependency edge",
)
async def add_service_dependency(
    service_id: str,
    req: ServiceDependencyCreate,
    service: Annotated[IncidentService, Depends(get_incident_service)],
) -> ServiceDependencySchema:
    """Register an upstream->downstream directed dependency edge."""
    try:
        return service.add_service_dependency(service_id, req)
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidDependencyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
