"""Pydantic v2 contracts and input-sanitization guards for Phase 06 Remediation & Governance."""

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PlanStatus = Literal[
    "DRAFT",
    "POLICY_REJECTED",
    "AWAITING_APPROVAL",
    "APPROVED",
    "EXECUTING",
    "EXECUTED",
    "FAILED",
    "ROLLED_BACK",
    "EXPIRED",
    "CANCELLED",
]

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ApprovalDecision = Literal["PENDING", "APPROVED", "REJECTED", "EXPIRED", "REVOKED"]

_UNSAFE_INPUT_RE = re.compile(
    r"(?i)(https?://|&&|\|\||[;`|]|[$][(]|/bin/|/usr/bin/|rm\s+-rf|powershell|cmd\.exe|<\s*script|\.\./)"
)
_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$")


def validate_safe_text(value: str, field_name: str = "value") -> str:
    """Reject arbitrary shell commands, scripts, path traversals, and URLs in remediation inputs."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if _UNSAFE_INPUT_RE.search(cleaned):
        raise ValueError(f"Unsafe shell, script, or URL pattern rejected in {field_name}")
    return cleaned


def validate_safe_identifier(value: str, field_name: str = "identifier") -> str:
    """Ensure service names, namespaces, revisions, and flag names contain safe identifier chars only."""
    cleaned = validate_safe_text(value, field_name)
    if not _SAFE_IDENT_RE.match(cleaned):
        raise ValueError(f"Invalid safe identifier format in {field_name}: '{cleaned}'")
    return cleaned


def validate_human_actor(value: str, field_name: str = "actor") -> str:
    """Reject blank or untrusted LLM/telemetry identifiers from acting as governance reviewers/executors."""
    cleaned = validate_safe_text(value, field_name)
    lowered = cleaned.lower()
    if lowered.startswith("llm") or "untrusted" in lowered or "telemetry_payload" in lowered:
        raise ValueError(f"Untrusted LLM or telemetry identity '{cleaned}' cannot authorize or execute actions")
    return cleaned


def sanitize_parameter_dict(obj: Any) -> Any:
    """Recursively validate every nested string parameter against unsafe command/URL patterns."""
    if isinstance(obj, str):
        return validate_safe_text(obj, "action_parameter")
    if isinstance(obj, dict):
        return {validate_safe_identifier(str(k), "parameter_key"): sanitize_parameter_dict(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [sanitize_parameter_dict(item) for item in obj]
    return obj


class ActionDefinitionSchema(BaseModel):
    """Registered allowlisted remediation action specification."""

    model_config = ConfigDict(from_attributes=True)

    action_id: str
    name: str
    description: str
    risk_level: RiskLevel
    rollback_capable: bool
    rollback_action_id: str | None = None
    timeout_seconds: float
    parameter_schema: dict[str, Any] = Field(default_factory=dict)
    preconditions: list[str] = Field(default_factory=list)
    expected_outcome: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class PolicyRuleSchema(BaseModel):
    """Deterministic governance policy definition."""

    model_config = ConfigDict(from_attributes=True)

    policy_id: str
    name: str
    description: str = ""
    priority: int = 100
    risk_level: RiskLevel
    environment: str = "*"
    require_approval: bool = True
    auto_authorize_allowed: bool = False
    default_deny: bool = False
    require_evidence: bool = True
    min_confidence: float = 0.5
    max_executions_per_incident: int = 5
    allowed_actions: list[str] = Field(default_factory=list)
    enabled: bool = True


class PolicyEvaluationResult(BaseModel):
    """Deterministic, auditable policy evaluation verdict."""

    allowed: bool
    auto_authorized: bool = False
    require_approval: bool = True
    policy_id: str
    risk_level: RiskLevel
    passed_conditions: list[str] = Field(default_factory=list)
    failed_conditions: list[str] = Field(default_factory=list)
    rationale: str
    evaluated_at: datetime


class RemediationPlanCreate(BaseModel):
    """Validated request to create a remediation proposal (directly or from an investigation)."""

    incident_id: str = Field(min_length=1, max_length=128)
    investigation_id: str | None = Field(default=None, max_length=128)
    proposed_action: str = Field(min_length=1, max_length=64)
    target_service: str = Field(min_length=1, max_length=128)
    environment: str = Field(default="development", max_length=64)
    action_parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=5, max_length=2000)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    expected_outcome: dict[str, Any] = Field(default_factory=dict)
    risk_level: RiskLevel | None = None
    estimated_impact: str = Field(default="Controlled single-service simulated change", max_length=500)
    rollback_strategy: dict[str, Any] = Field(default_factory=dict)
    preconditions: list[str] = Field(default_factory=list)
    postconditions: list[str] = Field(default_factory=list)
    ttl_seconds: int = Field(default=1800, ge=1, le=86400)
    created_by: str = Field(default="remediation-planner", min_length=2, max_length=128)

    @field_validator("proposed_action", "target_service", "environment")
    @classmethod
    def _check_ident(cls, value: str) -> str:
        return validate_safe_identifier(value)

    @field_validator("rationale", "estimated_impact", "created_by")
    @classmethod
    def _check_text(cls, value: str) -> str:
        return validate_safe_text(value)

    @field_validator("action_parameters")
    @classmethod
    def _check_params(cls, value: dict[str, Any]) -> dict[str, Any]:
        return sanitize_parameter_dict(value)  # type: ignore[no-any-return]


class FromInvestigationRequest(BaseModel):
    """Create a controlled remediation proposal derived from a Phase 05 investigation."""

    investigation_id: str = Field(min_length=1, max_length=128)
    proposed_action: str | None = Field(default=None, max_length=64)
    action_parameters: dict[str, Any] = Field(default_factory=dict)
    created_by: str = Field(default="phase05-recommendation", min_length=2, max_length=128)
    ttl_seconds: int = Field(default=1800, ge=1, le=86400)


class RemediationPlanModify(BaseModel):
    """Modify an existing plan (automatically increments version and revokes active approvals)."""

    proposed_action: str | None = Field(default=None, max_length=64)
    target_service: str | None = Field(default=None, max_length=128)
    action_parameters: dict[str, Any] | None = None
    rationale: str | None = Field(default=None, max_length=2000)
    actor: str | None = Field(default=None, min_length=2, max_length=128)
    reason: str = Field(min_length=3, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _check_actor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "actor")

    @field_validator("action_parameters")
    @classmethod
    def _check_params(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        return sanitize_parameter_dict(value)  # type: ignore[no-any-return]


class ApprovalRequestInput(BaseModel):
    """Submit a policy-passing plan for explicit human approval."""

    requested_by: str | None = Field(default=None, min_length=2, max_length=128)
    ttl_seconds: int = Field(default=900, ge=1, le=86400)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("requested_by")
    @classmethod
    def _check_requester(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "requested_by")


class ApprovalDecisionInput(BaseModel):
    """Explicit human approval or rejection tied to server-authenticated reviewer identity."""

    reviewed_by: str | None = Field(default=None, min_length=2, max_length=128)
    reviewer_role: str | None = Field(default=None, min_length=2, max_length=64)
    reason: str = Field(min_length=3, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("reviewed_by")
    @classmethod
    def _check_reviewer(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "reviewed_by")


class ExecutionRequestInput(BaseModel):
    """Controlled execution request requiring server-verified executor identity and optional idempotency key."""

    executed_by: str | None = Field(default=None, min_length=2, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=128)
    auto_rollback_on_failure: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("executed_by")
    @classmethod
    def _check_executor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "executed_by")


class RollbackRequestInput(BaseModel):
    """Rollback execution request with mandatory reason."""

    triggered_by: str | None = Field(default=None, min_length=2, max_length=128)
    reason: str = Field(min_length=3, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("triggered_by")
    @classmethod
    def _check_actor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "triggered_by")


class CancelPlanInput(BaseModel):
    """Cancel plan before execution."""

    actor: str | None = Field(default=None, min_length=2, max_length=128)
    reason: str = Field(min_length=3, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _check_cancel_actor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "actor")


class RemediationApprovalSchema(BaseModel):
    """Approval record representation."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    remediation_id: str
    plan_version: int
    plan_hash: str
    requested_by: str
    reviewed_by: str | None = None
    decision: ApprovalDecision | str
    decision_reason: str | None = None
    requested_at: datetime
    decided_at: datetime | None = None
    expires_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class ExecutionResultSchema(BaseModel):
    """Execution output & state snapshot returned by Execution Gateway."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    remediation_id: str
    approval_id: str | None = None
    idempotency_key: str
    action_id: str
    target_service: str
    adapter_name: str
    status: str
    pre_state: dict[str, Any]
    post_state: dict[str, Any]
    output: dict[str, Any]
    verified_outcome: bool
    error_details: str | None = None
    executed_by: str
    started_at: datetime
    completed_at: datetime | None = None
    duration_ms: float


class RollbackResultSchema(BaseModel):
    """Verified rollback attempt record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    remediation_id: str
    execution_id: str
    status: str
    restored_state: dict[str, Any]
    verified: bool
    error_details: str | None = None
    triggered_by: str
    reason: str
    started_at: datetime
    completed_at: datetime | None = None
    duration_ms: float


class AuditEventSchema(BaseModel):
    """Append-only governance audit record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    remediation_id: str
    incident_id: str | None = None
    event_type: str
    actor: str
    previous_state: str | None = None
    new_state: str | None = None
    reason: str
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")
    timestamp: datetime


class RemediationPlanSchema(BaseModel):
    """Compact remediation plan summary."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    plan_version: int
    plan_hash: str
    incident_id: str
    investigation_id: str | None = None
    proposed_action: str
    target_service: str
    environment: str
    action_parameters: dict[str, Any]
    rationale: str
    supporting_evidence_ids: list[str]
    expected_outcome: dict[str, Any]
    risk_level: RiskLevel | str
    estimated_impact: str
    rollback_strategy: dict[str, Any]
    preconditions: list[str]
    postconditions: list[str]
    plan_status: PlanStatus | str
    last_policy_decision: dict[str, Any] | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime
    expires_at: datetime


class RemediationPlanDetail(RemediationPlanSchema):
    """Full remediation plan detail including approvals, executions, and rollbacks."""

    approvals: list[RemediationApprovalSchema] = Field(default_factory=list)
    executions: list[ExecutionResultSchema] = Field(default_factory=list)
    rollbacks: list[RollbackResultSchema] = Field(default_factory=list)


class PaginatedPlansResponse(BaseModel):
    """Paginated remediation plans listing."""

    total: int
    count: int
    plans: list[RemediationPlanSchema]


class RemediationStatistics(BaseModel):
    """Aggregate Phase 06 remediation governance counters."""

    total_plans: int
    by_status: dict[str, int]
    plans_created: int
    policy_allowed: int
    policy_rejected: int
    approvals_granted: int
    approvals_rejected: int
    executions_succeeded: int
    executions_failed: int
    executions_blocked: int
    rollbacks_succeeded: int
    rollbacks_failed: int
