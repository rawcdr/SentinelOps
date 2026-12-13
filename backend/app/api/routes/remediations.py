"""FastAPI REST endpoints for Phase 06 Autonomous Remediation & Governance."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request

from app.incidents.repository import IncidentNotFoundError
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
from app.telemetry.ingestion.auth import enforce_payload_limits, verify_ingestion_auth

router = APIRouter(prefix="/api/v1/remediations", tags=["remediations"])

_AUTHORIZED_APPROVER_ROLES = frozenset({"sre-approver", "incident-commander", "admin"})
_AUTHORIZED_EXECUTOR_ROLES = frozenset({"sre-approver", "sre-operator", "incident-commander", "admin"})


def get_remediation_service(request: Request) -> RemediationService:
    """Retrieve lifecycle-managed RemediationService from FastAPI state."""
    return request.app.state.remediation_service  # type: ignore[no-any-return]


def _require_role(role: str | None, allowed: frozenset[str], action: str) -> None:
    if role is not None and role.strip().lower() not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Actor role '{role}' is not authorized to {action}",
        )


@router.get("/actions", response_model=list[ActionDefinitionSchema], summary="List allowlisted actions")
async def list_remediation_actions(
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[ActionDefinitionSchema]:
    return service.list_actions()


@router.get("/policies", response_model=list[PolicyRuleSchema], summary="List deterministic policies")
async def list_remediation_policies(
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[PolicyRuleSchema]:
    return service.list_policies()


@router.get("/statistics", response_model=RemediationStatistics, summary="Remediation governance metrics")
async def remediation_statistics(
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationStatistics:
    return service.get_statistics()


@router.post(
    "/",
    response_model=RemediationPlanSchema,
    status_code=201,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Create remediation plan",
)
async def create_remediation_plan(
    req: RemediationPlanCreate,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.create_plan(req)
    except (IncidentNotFoundError, LookupError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/from-investigation",
    response_model=RemediationPlanSchema,
    status_code=201,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Propose controlled remediation plan from Phase 05 investigation",
)
async def propose_from_investigation(
    req: FromInvestigationRequest,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.create_plan_from_investigation(req)
    except (IncidentNotFoundError, LookupError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/", response_model=PaginatedPlansResponse, summary="Filter and list remediation plans")
async def list_remediation_plans(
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
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanDetail:
    try:
        return service.get_plan_detail(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{remediation_id}/plan", response_model=RemediationPlanSchema, summary="Get remediation plan")
async def get_remediation_plan_only(
    remediation_id: str,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.get_plan_detail(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch(
    "/{remediation_id}/plan",
    response_model=RemediationPlanSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Modify plan (invalidates prior approvals)",
)
async def modify_remediation_plan(
    remediation_id: str,
    req: RemediationPlanModify,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.modify_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidActionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/{remediation_id}/policy", summary="Get latest deterministic policy decision")
async def get_remediation_policy(
    remediation_id: str,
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
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> list[AuditEventSchema]:
    try:
        return service.get_audit_events(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/evaluate",
    response_model=PolicyEvaluationResult,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Run deterministic policy evaluation",
)
async def evaluate_remediation_policy(
    remediation_id: str,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> PolicyEvaluationResult:
    try:
        return service.evaluate_policy(remediation_id)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/request-approval",
    response_model=RemediationApprovalSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Request explicit human approval",
)
async def request_remediation_approval(
    remediation_id: str,
    req: ApprovalRequestInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationApprovalSchema:
    try:
        return service.request_approval(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PolicyRejectedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/approve",
    response_model=RemediationApprovalSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Explicitly approve exact remediation plan version",
)
async def approve_remediation(
    remediation_id: str,
    req: ApprovalDecisionInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
    x_actor_role: Annotated[str | None, Header(alias="X-Actor-Role")] = None,
) -> RemediationApprovalSchema:
    _require_role(x_actor_role or req.reviewer_role, _AUTHORIZED_APPROVER_ROLES, "approve remediation")
    try:
        return service.approve_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ApprovalRequiredError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/reject",
    response_model=RemediationApprovalSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Explicitly reject remediation approval",
)
async def reject_remediation(
    remediation_id: str,
    req: ApprovalDecisionInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
    x_actor_role: Annotated[str | None, Header(alias="X-Actor-Role")] = None,
) -> RemediationApprovalSchema:
    _require_role(x_actor_role or req.reviewer_role, _AUTHORIZED_APPROVER_ROLES, "reject remediation")
    try:
        return service.reject_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ApprovalRequiredError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/execute",
    response_model=ExecutionResultSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Execute policy-passed & human-approved plan through Execution Gateway",
)
async def execute_remediation(
    remediation_id: str,
    req: ExecutionRequestInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
    x_actor_role: Annotated[str | None, Header(alias="X-Actor-Role")] = None,
) -> ExecutionResultSchema:
    _require_role(x_actor_role, _AUTHORIZED_EXECUTOR_ROLES, "execute remediation")
    try:
        return service.execute_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (PolicyRejectedError, ApprovalRequiredError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (DuplicateExecutionError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/cancel",
    response_model=RemediationPlanSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Cancel plan before execution",
)
async def cancel_remediation(
    remediation_id: str,
    req: CancelPlanInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
) -> RemediationPlanSchema:
    try:
        return service.cancel_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidRemediationStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/{remediation_id}/rollback",
    response_model=RollbackResultSchema,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Execute and verify rollback to pre-execution state",
)
async def rollback_remediation(
    remediation_id: str,
    req: RollbackRequestInput,
    service: Annotated[RemediationService, Depends(get_remediation_service)],
    x_actor_role: Annotated[str | None, Header(alias="X-Actor-Role")] = None,
) -> RollbackResultSchema:
    _require_role(x_actor_role, _AUTHORIZED_EXECUTOR_ROLES, "trigger rollback")
    try:
        return service.rollback_plan(remediation_id, req)
    except RemediationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (DuplicateRollbackError, InvalidRemediationStateError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
