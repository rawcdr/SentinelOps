"""FastAPI REST endpoints for Phase 06 Autonomous Remediation & Governance.

All routes enforce trusted server-side authentication and RBAC via
`app.remediation.auth`. Client-supplied `X-Actor-Role` headers and request-body
actor/role claims are never trusted for privilege decisions or audit attribution.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.incidents.repository import IncidentNotFoundError
from app.remediation.auth import (
    PERM_APPROVE,
    PERM_CANCEL,
    PERM_EVALUATE,
    PERM_EXECUTE,
    PERM_PLAN,
    PERM_READ,
    PERM_REJECT,
    PERM_REQUEST_APPROVAL,
    PERM_ROLLBACK,
    AuthenticatedPrincipal,
    require_remediation_permission,
)
from app.remediation.registry import InvalidActionError
from app.remediation.schemas import (
    ActionDefinitionSchema,
    ApprovalDecisionInput,
    ApprovalRequestInput,
    AuditEventSchema,
    CancelPlanInput,
    ExecutionRequestInput,
    ExecutionResultSchema,
    FromInvestigationRequest,
    PaginatedPlansResponse,
    PlanStatus,
    PolicyEvaluationResult,
    PolicyRuleSchema,
    RemediationApprovalSchema,
    RemediationPlanCreate,
    RemediationPlanDetail,
    RemediationPlanModify,
    RemediationPlanSchema,
    RemediationStatistics,
    RiskLevel,
    RollbackRequestInput,
    RollbackResultSchema,
)
from app.remediation.service import (
    ApprovalRequiredError,
    DuplicateExecutionError,
    DuplicateRollbackError,
    InvalidRemediationStateError,
    PolicyRejectedError,
    RemediationNotFoundError,
    RemediationService,
)
from app.telemetry.ingestion.auth import enforce_payload_limits

router = APIRouter(prefix="/api/v1/remediations", tags=["remediations"])


def get_remediation_service(request: Request) -> RemediationService:
    """Retrieve lifecycle-managed RemediationService from FastAPI state."""
    return request.app.state.remediation_service  # type: ignore[no-any-return]


def _auth_audit_meta(principal: AuthenticatedPrincipal) -> dict[str, Any]:
    return {
        "authenticated_actor": principal.actor_id,
        "authenticated_role": principal.role,
        "auth_source": principal.auth_source,
    }


@router.get("/actions", response_model=list[ActionDefinitionSchema], summary="List allowlisted actions")
async def list_remediation_actions(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[ActionDefinitionSchema]:
    return service.list_actions()


@router.get("/policies", response_model=list[PolicyRuleSchema], summary="List deterministic policies")
async def list_remediation_policies(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[PolicyRuleSchema]:
    return service.list_policies()


@router.get("/statistics", response_model=RemediationStatistics, summary="Remediation governance metrics")
async def remediation_statistics(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationStatistics:
    return service.get_statistics()


@router.post(
    "/",
    response_model=RemediationPlanSchema,
    status_code=201,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Create remediation plan",
)
async def create_remediation_plan(
    req: RemediationPlanCreate,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_PLAN))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    bound_req = req.model_copy(update={"created_by": principal.actor_id})
    try:
        return service.create_plan(bound_req)
    except (IncidentNotFoundError, LookupError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/from-investigation",
    response_model=RemediationPlanSchema,
    status_code=201,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Propose controlled remediation plan from Phase 05 investigation",
)
async def propose_from_investigation(
    req: FromInvestigationRequest,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_PLAN))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    bound_req = req.model_copy(update={"created_by": principal.actor_id})
    try:
        return service.create_plan_from_investigation(bound_req)
    except (IncidentNotFoundError, LookupError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/", response_model=PaginatedPlansResponse, summary="Filter and list remediation plans")
async def list_remediation_plans(
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
    incident_id: Annotated[str | None, Query()] = None,
    status: Annotated[PlanStatus | None, Query()] = None,
    risk_level: Annotated[RiskLevel | None, Query()] = None,
    target_service: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PaginatedPlansResponse:
    return service.list_plans(
        incident_id=incident_id,
        status=status,
        risk_level=risk_level,
        target_service=target_service,
        limit=limit,
        offset=offset,
    )


@router.get("/{remediation_id}", response_model=RemediationPlanDetail, summary="Get remediation detail")
async def get_remediation(
    remediation_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanDetail:
    try:
        return service.get_plan_detail(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{remediation_id}/plan", response_model=RemediationPlanSchema, summary="Get remediation plan")
async def get_remediation_plan_only(
    remediation_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.get_plan_detail(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch(
    "/{remediation_id}/plan",
    response_model=RemediationPlanSchema,
    dependencies=[Depends(enforce_payload_limits)],
    summary="Modify plan (invalidates prior approvals)",
)
async def modify_remediation_plan(
    remediation_id: str,
    req: RemediationPlanModify,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_PLAN))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    bound_req = req.model_copy(
        update={
            "actor": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.modify_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/{remediation_id}/policy", summary="Get latest deterministic policy decision")
async def get_remediation_policy(
    remediation_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> dict[str, Any]:
    try:
        detail = service.get_plan_detail(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "remediation_id": detail.id,
        "plan_status": detail.plan_status,
        "policy_decision": detail.last_policy_decision,
    }


@router.get("/{remediation_id}/audit", response_model=list[AuditEventSchema], summary="Get append-only audit trail")
async def get_remediation_audit(
    remediation_id: str,
    _principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_READ))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[AuditEventSchema]:
    try:
        return service.get_audit_events(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/evaluate",
    response_model=PolicyEvaluationResult,
    summary="Run deterministic policy evaluation",
)
async def evaluate_remediation_policy(
    remediation_id: str,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_EVALUATE))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> PolicyEvaluationResult:
    try:
        return service.evaluate_policy(
            remediation_id,
            actor=principal.actor_id,
            audit_metadata=_auth_audit_meta(principal),
        )
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/request-approval",
    response_model=RemediationApprovalSchema,
    summary="Request explicit human approval",
)
async def request_remediation_approval(
    remediation_id: str,
    req: ApprovalRequestInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_REQUEST_APPROVAL))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationApprovalSchema:
    bound_req = req.model_copy(
        update={
            "requested_by": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.request_approval(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PolicyRejectedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/approve",
    response_model=RemediationApprovalSchema,
    summary="Explicitly approve exact remediation plan version",
)
async def approve_remediation(
    remediation_id: str,
    req: ApprovalDecisionInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_APPROVE))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationApprovalSchema:
    # Identity and role ALWAYS come from verified server-side principal, never request payload/headers
    bound_req = req.model_copy(
        update={
            "reviewed_by": principal.actor_id,
            "reviewer_role": principal.role,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.approve_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ApprovalRequiredError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/reject",
    response_model=RemediationApprovalSchema,
    summary="Explicitly reject remediation approval",
)
async def reject_remediation(
    remediation_id: str,
    req: ApprovalDecisionInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_REJECT))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationApprovalSchema:
    bound_req = req.model_copy(
        update={
            "reviewed_by": principal.actor_id,
            "reviewer_role": principal.role,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.reject_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ApprovalRequiredError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/execute",
    response_model=ExecutionResultSchema,
    summary="Execute policy-passed & human-approved plan through Execution Gateway",
)
async def execute_remediation(
    remediation_id: str,
    req: ExecutionRequestInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_EXECUTE))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> ExecutionResultSchema:
    bound_req = req.model_copy(
        update={
            "executed_by": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.execute_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (PolicyRejectedError, ApprovalRequiredError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (DuplicateExecutionError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/cancel",
    response_model=RemediationPlanSchema,
    summary="Cancel plan before execution",
)
async def cancel_remediation(
    remediation_id: str,
    req: CancelPlanInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_CANCEL))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    bound_req = req.model_copy(
        update={
            "actor": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.cancel_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/rollback",
    response_model=RollbackResultSchema,
    summary="Execute and verify rollback to pre-execution state",
)
async def rollback_remediation(
    remediation_id: str,
    req: RollbackRequestInput,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_remediation_permission(PERM_ROLLBACK))],
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RollbackResultSchema:
    bound_req = req.model_copy(
        update={
            "triggered_by": principal.actor_id,
            "metadata": {**dict(req.metadata), **_auth_audit_meta(principal)},
        }
    )
    try:
        return service.rollback_plan(remediation_id, bound_req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (DuplicateRollbackError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
