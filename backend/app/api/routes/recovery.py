"""FastAPI REST endpoints for Phase 07 Independent Recovery Verification & Hardening.

All routes enforce trusted server-side RBAC (`app.remediation.auth`). Callers
can NEVER directly mark an incident as recovered via HTTP payload; status is
computed strictly by `RecoveryVerificationService` and `RecoveryDecisionEngine`.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.incidents.repository import IncidentNotFoundError
from app.incidents.schemas.incident import IncidentEventSchema
from app.recovery.schemas import (
    BaselineCaptureInput,
    CancelVerificationInput,
    IncidentRecoveryStatus,
    PaginatedVerificationsResponse,
    RecoveryBaselineSchema,
    RecoveryDecisionSchema,
    RecoveryObservationSchema,
    RecoveryStatistics,
    RecoveryStatus,
    RecoveryVerificationCreate,
    RecoveryVerificationDetail,
    RecoveryVerificationSchema,
    RetryVerificationInput,
    ServiceHealthReport,
    SLOPolicyConfig,
)
from app.recovery.service import (
    InvalidExecutionReferenceError,
    InvalidRecoveryStateError,
    RecoveryNotFoundError,
    RecoveryVerificationService,
)
from app.remediation.auth import (
    PERM_RECOVERY_CANCEL,
    PERM_RECOVERY_READ,
    PERM_RECOVERY_VERIFY,
    AuthenticatedPrincipal,
    require_remediation_permission,
)
from app.telemetry.ingestion.auth import enforce_payload_limits

router = APIRouter(prefix="/api/v1/recovery", tags=["recovery"])


def get_recovery_service(request: Request) -> RecoveryVerificationService:
    """Retrieve lifecycle-managed RecoveryVerificationService from FastAPI app state."""
    return request.app.state.recovery_service  # type: ignore[no-any-return]


def _auth_meta(principal: AuthenticatedPrincipal) -> dict[str, Any]:
    return {
        "authenticated_actor": principal.actor_id,
        "authenticated_role": principal.role,
        "auth_source": principal.auth_source,
    }


@router.get("/statistics", response_model=RecoveryStatistics, summary="Recovery verification operational metrics")
async def recovery_statistics(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryStatistics:
    return service.get_statistics()


@router.get("/slos", response_model=SLOPolicyConfig, summary="Get configured recovery SLO thresholds")
async def recovery_slos(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> SLOPolicyConfig:
    return service.default_slo_policy()


@router.get("/health", summary="Get recovery verification subsystem health")
async def recovery_subsystem_health(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> dict[str, Any]:
    return service.get_health()


@router.post(
    "/baselines",
    response_model=RecoveryBaselineSchema,
    status_code=201,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Capture pre-remediation metric baseline",
)
async def capture_baseline(
    req: BaselineCaptureInput,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_VERIFY))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryBaselineSchema:
    try:
        return service.capture_baseline(req)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/incidents/{incident_id}/status", response_model=IncidentRecoveryStatus, summary="Incident recovery status"
)
async def get_incident_recovery_status(
    incident_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> IncidentRecoveryStatus:
    try:
        return service.get_incident_recovery_status(incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/services/{service_name}/health", response_model=ServiceHealthReport, summary="Service dependency health")
async def get_service_recovery_health(
    service_name: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> ServiceHealthReport:
    return service.get_service_health(service_name)


@router.post(
    "/",
    response_model=RecoveryVerificationDetail,
    status_code=201,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Trigger independent deterministic recovery verification",
)
async def create_recovery_verification(
    req: RecoveryVerificationCreate,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_VERIFY))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryVerificationDetail:
    bound = req.model_copy(
        update={
            "created_by": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_meta(principal)},
        }
    )
    try:
        return service.verify_recovery(bound)
    except (IncidentNotFoundError, InvalidExecutionReferenceError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/", response_model=PaginatedVerificationsResponse, summary="List recovery verifications")
async def list_recovery_verifications(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
    incident_id: Annotated[str | None, Query()] = None,
    status: Annotated[RecoveryStatus | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedVerificationsResponse:
    return service.list_verifications(incident_id=incident_id, status=status, limit=limit, offset=offset)


@router.get("/{verification_id}", response_model=RecoveryVerificationDetail, summary="Get recovery verification detail")
async def get_recovery_verification(
    verification_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryVerificationDetail:
    try:
        return service.get_verification_detail(verification_id)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{verification_id}/observations",
    response_model=list[RecoveryObservationSchema],
    summary="List verification observations",
)
async def get_verification_observations(
    verification_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> list[RecoveryObservationSchema]:
    try:
        return service.get_observations(verification_id)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{verification_id}/decision",
    response_model=list[RecoveryDecisionSchema],
    summary="List append-only verification decision history",
)
async def get_verification_decisions(
    verification_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> list[RecoveryDecisionSchema]:
    try:
        return service.get_decisions(verification_id)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{verification_id}/timeline",
    response_model=list[IncidentEventSchema],
    summary="List associated incident timeline",
)
async def get_verification_timeline(
    verification_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_READ))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> list[IncidentEventSchema]:
    try:
        return service.get_incident_timeline(verification_id)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{verification_id}/retry",
    response_model=RecoveryVerificationDetail,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Retry verification pass with fresh telemetry",
)
async def retry_recovery_verification(
    verification_id: str,
    req: RetryVerificationInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_VERIFY))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryVerificationDetail:
    bound = req.model_copy(
        update={
            "actor": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_meta(principal)},
        }
    )
    try:
        return service.retry_verification(verification_id, bound)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidRecoveryStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{verification_id}/cancel",
    response_model=RecoveryVerificationSchema,
    summary="Cancel recovery verification",
)
async def cancel_recovery_verification(
    verification_id: str,
    req: CancelVerificationInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_RECOVERY_CANCEL))],
    service: Annotated[RecoveryVerificationService, Depends(get_recovery_service)],
) -> RecoveryVerificationSchema:
    bound = req.model_copy(
        update={
            "actor": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_meta(principal)},
        }
    )
    try:
        return service.cancel_verification(verification_id, bound)
    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidRecoveryStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
