"""RemediationService: Planning, Deterministic Policy Gate, Approval, Execution Gateway & Rollback."""

import hashlib
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from prometheus_client import Counter, Histogram
from sqlalchemy import Select, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.config.settings import Settings
from app.database.base import Base, ensure_utc
from app.database.session import transaction_scope
from app.incidents.incident_service import IncidentService
from app.incidents.repository import IncidentRepository
from app.investigations.models import InvestigationRecord
from app.remediation.adapter import AdapterExecutionOutcome
from app.remediation.infra_adapters import RemediationAdapterProtocol, build_remediation_adapter
from app.remediation.models import (
    RemediationApprovalRecord,
    RemediationAuditEventRecord,
    RemediationExecutionRecord,
    RemediationPlanRecord,
    RemediationRollbackRecord,
)
from app.remediation.policy_engine import DeterministicPolicyEngine
from app.remediation.registry import ActionRegistry, InvalidActionError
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
    PolicyEvaluationResult,
    PolicyRuleSchema,
    RemediationApprovalSchema,
    RemediationPlanCreate,
    RemediationPlanDetail,
    RemediationPlanModify,
    RemediationPlanSchema,
    RemediationStatistics,
    RollbackRequestInput,
    RollbackResultSchema,
    validate_human_actor,
)

REMEDIATION_PLANS_TOTAL = Counter(
    "sentinelops_remediation_plans_total",
    "Total remediation plans created.",
    ["risk_level"],
)
POLICY_EVALUATIONS_TOTAL = Counter(
    "sentinelops_remediation_policy_evaluations_total",
    "Deterministic policy evaluation verdicts.",
    ["outcome"],
)
EXECUTIONS_TOTAL = Counter(
    "sentinelops_remediation_executions_total",
    "Remediation executions by final status.",
    ["status"],
)
ROLLBACKS_TOTAL = Counter(
    "sentinelops_remediation_rollbacks_total",
    "Remediation rollback outcomes.",
    ["status"],
)
EXECUTION_DURATION_SECONDS = Histogram(
    "sentinelops_remediation_execution_seconds",
    "Execution duration of controlled remediation actions.",
)

_ACTION_KEYWORD_MAP: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("pool", "restart_service", {"graceful_drain_seconds": 5, "reason": "Clear saturated DB connection pool"}),
    ("memory", "restart_service", {"graceful_drain_seconds": 10, "reason": "Reset high-memory service workers"}),
    ("replica", "scale_replicas", {"replicas": 4}),
    ("scale", "scale_replicas", {"replicas": 4}),
    ("cpu", "scale_replicas", {"replicas": 4}),
    ("flag", "disable_feature_flag", {"flag_name": "new_checkout_flow"}),
    ("cache", "clear_cache", {"namespace": "pricing", "max_entries": 1000}),
    ("config", "restore_service_config", {"config_version": "v1.4.1"}),
    ("rollback", "execute_rollback", {"target_revision": "rev-prev-stable"}),
)


class RemediationNotFoundError(LookupError):
    """Raised when a remediation plan cannot be located."""


class PolicyRejectedError(ValueError):
    """Raised when deterministic policy evaluation blocks a remediation plan."""


class ApprovalRequiredError(ValueError):
    """Raised when valid unexpired human approval is missing or rejected."""


class DuplicateExecutionError(ValueError):
    """Raised on duplicate execution or duplicate idempotency key."""


class DuplicateRollbackError(ValueError):
    """Raised when attempting to roll back an already rolled-back execution."""


class InvalidRemediationStateError(ValueError):
    """Raised when an operation is disallowed in the plan's current status."""


def _require_actor(value: str | None, field_name: str) -> str:
    if value is None:
        raise ValueError(f"{field_name} is required from an authenticated principal")
    return validate_human_actor(value, field_name)


def _compute_plan_hash(action: str, target_service: str, params: dict[str, Any], version: int) -> str:
    canonical = json.dumps(
        {"action": action, "target_service": target_service, "params": params, "version": version},
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


@dataclass(slots=True)
class RemediationCounters:
    """In-process Phase 06 telemetry counters."""

    plans_created: int = 0
    policy_allowed: int = 0
    policy_rejected: int = 0
    approvals_granted: int = 0
    approvals_rejected: int = 0
    executions_succeeded: int = 0
    executions_failed: int = 0
    executions_blocked: int = 0
    rollbacks_succeeded: int = 0
    rollbacks_failed: int = 0


class RemediationService:
    """Orchestrates remediation planning, policy gating, approvals, execution & rollback."""

    def __init__(
        self,
        settings: Settings,
        *,
        incident_service: IncidentService,
        registry: ActionRegistry | None = None,
        policy_engine: DeterministicPolicyEngine | None = None,
        adapter: RemediationAdapterProtocol | None = None,
    ) -> None:
        self.settings = settings
        self.incident_service = incident_service
        self.registry = registry or ActionRegistry()
        self.policy_engine = policy_engine or DeterministicPolicyEngine(self.registry)
        self.adapter: Any = adapter or build_remediation_adapter(settings)
        self._incident_repo = IncidentRepository()
        self.stats = RemediationCounters()
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sentinelops-remediation")
        self._seeded = False

    def shutdown(self) -> None:
        """Release bounded executor worker threads gracefully on application shutdown."""
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _get_lock(self, remediation_id: str) -> threading.Lock:
        with self._locks_guard:
            if remediation_id not in self._locks:
                self._locks[remediation_id] = threading.Lock()
            return self._locks[remediation_id]

    def ensure_schema_and_seed(self) -> None:
        """Initialize SQLite schema in unit tests and seed actions/policies cleanly."""
        if str(self.incident_service.engine.url).startswith("sqlite"):
            Base.metadata.create_all(self.incident_service.engine)
        if not self._seeded:
            try:
                with transaction_scope(self.incident_service.session_factory) as session:
                    self.registry.seed_database(session)
                    self.policy_engine.seed_database(session)
                self._seeded = True
            except SQLAlchemyError:
                pass

    def _append_audit(
        self,
        session: Session,
        *,
        remediation_id: str,
        incident_id: str | None,
        event_type: str,
        actor: str,
        reason: str,
        previous_state: str | None = None,
        new_state: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        session.add(
            RemediationAuditEventRecord(
                remediation_id=remediation_id,
                incident_id=incident_id,
                event_type=event_type,
                actor=actor,
                previous_state=previous_state,
                new_state=new_state,
                reason=reason,
                metadata_json=metadata or {},
                timestamp=datetime.now(UTC),
            )
        )

    def create_plan(self, req: RemediationPlanCreate) -> RemediationPlanSchema:
        """Validate and persist a DRAFT remediation plan with audit record."""
        self.ensure_schema_and_seed()
        # Validate action registry & parameters if action is registered; if unregistered, allow DRAFT creation
        # OR reject invalid parameters cleanly; Policy Engine explicitly rejects unregistered actions too!
        params = dict(req.action_parameters)
        risk_lvl = req.risk_level or "MEDIUM"
        expected_out = dict(req.expected_outcome)
        rollback_strat = dict(req.rollback_strategy)
        preconds = list(req.preconditions)

        try:
            act_def = self.registry.get(req.proposed_action)
            params = self.registry.validate_parameters(req.proposed_action, params)
            risk_lvl = self.registry.effective_risk(req.proposed_action, req.risk_level)
            if not expected_out:
                expected_out = dict(act_def.expected_outcome)
            if not preconds:
                preconds = list(act_def.preconditions)
            if not rollback_strat:
                rollback_strat = {
                    "rollback_capable": act_def.rollback_capable,
                    "rollback_action_id": act_def.rollback_action_id,
                    "strategy": "Restore captured pre-execution simulated state"
                    if act_def.rollback_capable
                    else "NON_ROLLBACKABLE: stricter approval enforced",
                }
        except InvalidActionError as exc:
            # Known registered action with bad params fails validation; unknown actions rejected cleanly
            raise InvalidActionError(str(exc)) from exc

        now = datetime.now(UTC)
        exp = now + timedelta(seconds=req.ttl_seconds)

        with transaction_scope(self.incident_service.session_factory) as session:
            # Verify incident exists (raises IncidentNotFoundError if not)
            inc = self._incident_repo.get_incident(session, req.incident_id)
            if req.investigation_id and session.get(InvestigationRecord, req.investigation_id) is None:
                raise LookupError(f"Investigation '{req.investigation_id}' not found")

            p_hash = _compute_plan_hash(req.proposed_action, req.target_service, params, 1)
            plan = RemediationPlanRecord(
                plan_version=1,
                plan_hash=p_hash,
                incident_id=inc.id,
                investigation_id=req.investigation_id,
                proposed_action=req.proposed_action,
                target_service=req.target_service,
                environment=req.environment,
                action_parameters=params,
                rationale=req.rationale,
                supporting_evidence_ids=list(req.supporting_evidence_ids),
                expected_outcome=expected_out,
                risk_level=risk_lvl,
                estimated_impact=req.estimated_impact,
                rollback_strategy=rollback_strat,
                preconditions=preconds,
                postconditions=list(req.postconditions) or ["expected_outcome_verified"],
                plan_status="DRAFT",
                created_by=req.created_by,
                created_at=now,
                updated_at=now,
                expires_at=exp,
            )
            session.add(plan)
            session.flush()
            self._append_audit(
                session,
                remediation_id=plan.id,
                incident_id=inc.id,
                event_type="PLAN_CREATED",
                actor=req.created_by,
                previous_state=None,
                new_state="DRAFT",
                reason=f"Created remediation plan {plan.proposed_action} for {plan.target_service}",
                metadata={"plan_version": 1, "plan_hash": p_hash, "risk_level": risk_lvl},
            )
            self.stats.plans_created += 1
            REMEDIATION_PLANS_TOTAL.labels(risk_level=risk_lvl).inc()
            return RemediationPlanSchema.model_validate(plan)

    def create_plan_from_investigation(self, req: FromInvestigationRequest) -> RemediationPlanSchema:
        """Convert a Phase 05 Investigation recommendation into a controlled RemediationPlan."""
        self.ensure_schema_and_seed()
        with transaction_scope(self.incident_service.session_factory) as session:
            inv = session.get(InvestigationRecord, req.investigation_id)
            if inv is None:
                raise LookupError(f"Investigation '{req.investigation_id}' not found")
            inc = self._incident_repo.get_incident(session, inv.incident_id)
            inc_id = inc.id
            primary_svc = inc.primary_service

        selected = inv.selected_root_cause or {}
        target_svc = str(selected.get("affected_service") or primary_svc)
        rec_text = str(selected.get("recommended_next_action") or selected.get("root_cause_description") or "").lower()
        report = inv.final_report or {}
        ev_ids = list(selected.get("supporting_evidence_ids") or report.get("supporting_evidence") or [])

        chosen_action = req.proposed_action
        chosen_params = dict(req.action_parameters)
        if not chosen_action:
            chosen_action = "restart_service"
            chosen_params = {"graceful_drain_seconds": 5, "reason": "Investigation-recommended service recovery"}
            for kw, act_id, default_params in _ACTION_KEYWORD_MAP:
                if kw in rec_text:
                    chosen_action = act_id
                    if not chosen_params or chosen_action == act_id:
                        chosen_params = dict(default_params)
                    break

        rationale = (
            f"Derived from Phase 05 investigation {inv.id} (status={inv.status}): "
            f"{selected.get('root_cause_description', 'See investigation report')}."
        )
        return self.create_plan(
            RemediationPlanCreate(
                incident_id=inc_id,
                investigation_id=inv.id,
                proposed_action=chosen_action,
                target_service=target_svc,
                action_parameters=chosen_params,
                rationale=rationale[:1900],
                supporting_evidence_ids=[str(e) for e in ev_ids],
                created_by=req.created_by,
                ttl_seconds=req.ttl_seconds,
            )
        )

    def modify_plan(self, remediation_id: str, req: RemediationPlanModify) -> RemediationPlanSchema:
        """Modify a plan safely; automatically increments plan_version & revokes existing approvals."""
        self.ensure_schema_and_seed()
        actor = _require_actor(req.actor, "actor")
        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            if plan.plan_status in {"EXECUTING", "EXECUTED", "ROLLED_BACK", "CANCELLED"}:
                raise InvalidRemediationStateError(f"Cannot modify plan in status '{plan.plan_status}'")

            new_action = req.proposed_action or plan.proposed_action
            new_service = req.target_service or plan.target_service
            new_params = (
                self.registry.validate_parameters(new_action, req.action_parameters)
                if req.action_parameters is not None
                else self.registry.validate_parameters(new_action, plan.action_parameters)
            )
            act_def = self.registry.get(new_action)

            prev_status = plan.plan_status
            plan.proposed_action = new_action
            plan.target_service = new_service
            plan.action_parameters = new_params
            plan.risk_level = self.registry.effective_risk(new_action)
            if req.rationale is not None:
                plan.rationale = req.rationale
            plan.plan_version += 1
            plan.plan_hash = _compute_plan_hash(new_action, new_service, new_params, plan.plan_version)
            plan.plan_status = "DRAFT"
            plan.last_policy_decision = None
            plan.rollback_strategy = {
                "rollback_capable": act_def.rollback_capable,
                "rollback_action_id": act_def.rollback_action_id,
            }
            plan.updated_at = now

            # Revoke any previously GRANTED or PENDING approvals tied to older versions
            revoked_count = 0
            for app in plan.approvals:
                if app.decision in {"APPROVED", "PENDING"}:
                    prev_dec = app.decision
                    app.decision = "REVOKED"
                    app.decision_reason = f"Revoked due to plan modification to v{plan.plan_version}: {req.reason}"
                    app.decided_at = now
                    revoked_count += 1
                    self._append_audit(
                        session,
                        remediation_id=plan.id,
                        incident_id=plan.incident_id,
                        event_type="APPROVAL_REVOKED",
                        actor=actor,
                        previous_state=prev_dec,
                        new_state="REVOKED",
                        reason=f"Approval {app.id} invalidated by modification to v{plan.plan_version}",
                        metadata={"approval_id": app.id, "new_version": plan.plan_version, **(req.metadata or {})},
                    )

            self._append_audit(
                session,
                remediation_id=plan.id,
                incident_id=plan.incident_id,
                event_type="PLAN_MODIFIED",
                actor=actor,
                previous_state=prev_status,
                new_state="DRAFT",
                reason=req.reason,
                metadata={
                    "plan_version": plan.plan_version,
                    "plan_hash": plan.plan_hash,
                    "revoked_approvals": revoked_count,
                    **(req.metadata or {}),
                },
            )
            session.flush()
            return RemediationPlanSchema.model_validate(plan)

    def evaluate_policy(
        self,
        remediation_id: str,
        *,
        actor: str = "policy-engine",
        audit_metadata: dict[str, Any] | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate plan against deterministic PolicyEngine and persist verdict & audit record."""
        self.ensure_schema_and_seed()
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")

            executed_cnt = int(
                session.scalar(
                    select(func.count(RemediationExecutionRecord.id))
                    .join(RemediationPlanRecord, RemediationExecutionRecord.remediation_id == RemediationPlanRecord.id)
                    .where(
                        RemediationPlanRecord.incident_id == plan.incident_id,
                        RemediationExecutionRecord.status == "EXECUTED",
                    )
                )
                or 0
            )
            verdict = self.policy_engine.evaluate(session, plan, executed_count_for_incident=executed_cnt)
            prev_status = plan.plan_status
            plan.last_policy_decision = verdict.model_dump(mode="json")

            if not verdict.allowed:
                self.stats.policy_rejected += 1
                POLICY_EVALUATIONS_TOTAL.labels(outcome="rejected").inc()
                if plan.plan_status not in {"EXECUTING", "EXECUTED", "ROLLED_BACK", "CANCELLED"}:
                    plan.plan_status = "POLICY_REJECTED"
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="POLICY_REJECTED",
                    actor=actor,
                    previous_state=prev_status,
                    new_state=plan.plan_status,
                    reason=verdict.rationale,
                    metadata={
                        "failed_conditions": verdict.failed_conditions,
                        "policy_id": verdict.policy_id,
                        **(audit_metadata or {}),
                    },
                )
            else:
                self.stats.policy_allowed += 1
                POLICY_EVALUATIONS_TOTAL.labels(outcome="allowed").inc()
                if verdict.auto_authorized and plan.plan_status in {"DRAFT", "AWAITING_APPROVAL"}:
                    plan.plan_status = "APPROVED"
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="POLICY_EVALUATED",
                    actor=actor,
                    previous_state=prev_status,
                    new_state=plan.plan_status,
                    reason=verdict.rationale,
                    metadata={
                        "policy_id": verdict.policy_id,
                        "auto_authorized": verdict.auto_authorized,
                        "require_approval": verdict.require_approval,
                        **(audit_metadata or {}),
                    },
                )
            session.flush()
            return verdict

    def request_approval(self, remediation_id: str, req: ApprovalRequestInput) -> RemediationApprovalSchema:
        """Evaluate policy and create a PENDING human approval tied to current version/hash."""
        requester = _require_actor(req.requested_by, "requested_by")
        verdict = self.evaluate_policy(remediation_id, actor=requester, audit_metadata=dict(req.metadata or {}))
        if not verdict.allowed:
            raise PolicyRejectedError(verdict.rationale)

        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            if plan.plan_status in {"EXECUTED", "ROLLED_BACK", "CANCELLED", "EXPIRED"}:
                raise InvalidRemediationStateError(f"Cannot request approval in status '{plan.plan_status}'")

            # Prevent duplicate PENDING approval for the exact same version
            existing_pending = session.scalar(
                select(RemediationApprovalRecord).where(
                    RemediationApprovalRecord.remediation_id == plan.id,
                    RemediationApprovalRecord.plan_version == plan.plan_version,
                    RemediationApprovalRecord.decision == "PENDING",
                )
            )
            if existing_pending is not None:
                return RemediationApprovalSchema.model_validate(existing_pending)

            app = RemediationApprovalRecord(
                remediation_id=plan.id,
                plan_version=plan.plan_version,
                plan_hash=plan.plan_hash,
                requested_by=requester,
                decision="PENDING",
                requested_at=now,
                expires_at=min(ensure_utc(plan.expires_at) or now, now + timedelta(seconds=req.ttl_seconds)),
                metadata_json=dict(req.metadata),
            )
            prev_status = plan.plan_status
            plan.plan_status = "AWAITING_APPROVAL"
            session.add(app)
            session.flush()
            self._append_audit(
                session,
                remediation_id=plan.id,
                incident_id=plan.incident_id,
                event_type="APPROVAL_REQUESTED",
                actor=requester,
                previous_state=prev_status,
                new_state="AWAITING_APPROVAL",
                reason=f"Requested explicit human approval for plan v{plan.plan_version}",
                metadata={"approval_id": app.id, "expires_at": app.expires_at.isoformat(), **(req.metadata or {})},
            )
            return RemediationApprovalSchema.model_validate(app)

    def _decide_approval(
        self,
        remediation_id: str,
        *,
        approve: bool,
        req: ApprovalDecisionInput,
    ) -> RemediationApprovalSchema:
        reviewer = _require_actor(req.reviewed_by, "reviewed_by")
        reviewer_role = (req.reviewer_role or "direct-service-reviewer").strip()
        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            if plan.plan_status in {"CANCELLED", "EXECUTED", "ROLLED_BACK", "POLICY_REJECTED"}:
                raise InvalidRemediationStateError(f"Cannot record approval decision in status '{plan.plan_status}'")

            latest = session.scalar(
                select(RemediationApprovalRecord)
                .where(
                    RemediationApprovalRecord.remediation_id == plan.id,
                    RemediationApprovalRecord.plan_version == plan.plan_version,
                )
                .order_by(RemediationApprovalRecord.requested_at.desc())
            )
            if latest is None:
                raise ApprovalRequiredError(
                    f"No approval request exists for plan '{plan.id}' v{plan.plan_version}; call request-approval first"
                )
            if latest.decision == "APPROVED":
                raise InvalidRemediationStateError(
                    "Duplicate approval prevented: current plan version already approved"
                )
            if latest.decision in {"REJECTED", "REVOKED", "EXPIRED"}:
                raise InvalidRemediationStateError(f"Approval already finalized with decision '{latest.decision}'")

            exp = ensure_utc(latest.expires_at)
            if exp is None or exp <= now:
                latest.decision = "EXPIRED"
                latest.decided_at = now
                latest.decision_reason = "Approval window expired before human review"
                plan.plan_status = "EXPIRED"
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="APPROVAL_EXPIRED",
                    actor=reviewer,
                    previous_state="PENDING",
                    new_state="EXPIRED",
                    reason="Approval expired prior to review",
                    metadata={"approval_id": latest.id, **(req.metadata or {})},
                )
                session.flush()
                raise ApprovalRequiredError("Approval expired before review")

            latest.reviewed_by = reviewer
            latest.decided_at = now
            latest.decision_reason = req.reason
            meta = dict(latest.metadata_json or {})
            meta["reviewer_role"] = reviewer_role
            meta.update(req.metadata)
            latest.metadata_json = meta

            if approve:
                latest.decision = "APPROVED"
                prev_status = plan.plan_status
                plan.plan_status = "APPROVED"
                self.stats.approvals_granted += 1
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="APPROVAL_DECIDED",
                    actor=reviewer,
                    previous_state=prev_status,
                    new_state="APPROVED",
                    reason=req.reason,
                    metadata={
                        "approval_id": latest.id,
                        "decision": "APPROVED",
                        "role": reviewer_role,
                        **(req.metadata or {}),
                    },
                )
            else:
                latest.decision = "REJECTED"
                prev_status = plan.plan_status
                plan.plan_status = "DRAFT"
                self.stats.approvals_rejected += 1
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="APPROVAL_DECIDED",
                    actor=reviewer,
                    previous_state=prev_status,
                    new_state="REJECTED",
                    reason=req.reason,
                    metadata={
                        "approval_id": latest.id,
                        "decision": "REJECTED",
                        "role": reviewer_role,
                        **(req.metadata or {}),
                    },
                )
            session.flush()
            return RemediationApprovalSchema.model_validate(latest)

    def approve_plan(self, remediation_id: str, req: ApprovalDecisionInput) -> RemediationApprovalSchema:
        return self._decide_approval(remediation_id, approve=True, req=req)

    def reject_plan(self, remediation_id: str, req: ApprovalDecisionInput) -> RemediationApprovalSchema:
        return self._decide_approval(remediation_id, approve=False, req=req)

    def execute_plan(self, remediation_id: str, req: ExecutionRequestInput) -> ExecutionResultSchema:
        """Controlled Execution Gateway enforcing policy, approval, locking, timeout & idempotency."""
        self.ensure_schema_and_seed()
        executor = _require_actor(req.executed_by, "executed_by")
        audit_meta = dict(req.metadata or {})
        lock = self._get_lock(remediation_id)
        if not lock.acquire(blocking=False):
            self.stats.executions_blocked += 1
            raise DuplicateExecutionError(f"Execution already in progress for remediation '{remediation_id}'")

        try:
            now = datetime.now(UTC)
            idem_key = req.idempotency_key or f"exec-{remediation_id}-{uuid.uuid4().hex[:8]}"

            # 1. Atomic validation & state lock inside transaction
            with transaction_scope(self.incident_service.session_factory) as session:
                if (
                    session.scalar(
                        select(RemediationExecutionRecord).where(RemediationExecutionRecord.idempotency_key == idem_key)
                    )
                    is not None
                ):
                    self.stats.executions_blocked += 1
                    raise DuplicateExecutionError(f"Duplicate execution idempotency_key '{idem_key}' rejected")

                plan = session.get(RemediationPlanRecord, remediation_id)
                if plan is None:
                    raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
                if plan.plan_status in {"EXECUTING", "EXECUTED", "ROLLED_BACK"}:
                    self.stats.executions_blocked += 1
                    raise DuplicateExecutionError(f"Remediation plan already in status '{plan.plan_status}'")
                if plan.plan_status in {"CANCELLED", "EXPIRED", "POLICY_REJECTED"}:
                    self.stats.executions_blocked += 1
                    raise InvalidRemediationStateError(f"Cannot execute plan in status '{plan.plan_status}'")

                # Revalidate policy immediately prior to execution
                executed_cnt = int(
                    session.scalar(
                        select(func.count(RemediationExecutionRecord.id))
                        .join(
                            RemediationPlanRecord,
                            RemediationExecutionRecord.remediation_id == RemediationPlanRecord.id,
                        )
                        .where(
                            RemediationPlanRecord.incident_id == plan.incident_id,
                            RemediationExecutionRecord.status == "EXECUTED",
                        )
                    )
                    or 0
                )
                verdict = self.policy_engine.evaluate(session, plan, executed_count_for_incident=executed_cnt)
                if not verdict.allowed:
                    self.stats.executions_blocked += 1
                    plan.plan_status = "POLICY_REJECTED"
                    self._append_audit(
                        session,
                        remediation_id=plan.id,
                        incident_id=plan.incident_id,
                        event_type="POLICY_REJECTED",
                        actor=executor,
                        new_state="POLICY_REJECTED",
                        reason=f"Execution blocked on policy revalidation: {verdict.rationale}",
                        metadata=audit_meta,
                    )
                    raise PolicyRejectedError(verdict.rationale)

                approval_id: str | None = None
                if not verdict.auto_authorized:
                    # Must have explicit, unexpired APPROVED approval matching exact plan_version & plan_hash
                    app = session.scalar(
                        select(RemediationApprovalRecord)
                        .where(
                            RemediationApprovalRecord.remediation_id == plan.id,
                            RemediationApprovalRecord.plan_version == plan.plan_version,
                            RemediationApprovalRecord.plan_hash == plan.plan_hash,
                            RemediationApprovalRecord.decision == "APPROVED",
                        )
                        .order_by(RemediationApprovalRecord.decided_at.desc())
                    )
                    if app is None:
                        self.stats.executions_blocked += 1
                        raise ApprovalRequiredError(
                            f"Missing valid APPROVED decision for plan v{plan.plan_version} (hash={plan.plan_hash})"
                        )
                    app_exp = ensure_utc(app.expires_at)
                    if app_exp is None or app_exp <= now:
                        app.decision = "EXPIRED"
                        plan.plan_status = "EXPIRED"
                        self.stats.executions_blocked += 1
                        self._append_audit(
                            session,
                            remediation_id=plan.id,
                            incident_id=plan.incident_id,
                            event_type="APPROVAL_EXPIRED",
                            actor=executor,
                            previous_state="APPROVED",
                            new_state="EXPIRED",
                            reason="Approval expired prior to execution",
                            metadata={"approval_id": app.id, **audit_meta},
                        )
                        session.flush()
                        raise ApprovalRequiredError("Approval expired; re-approval required before execution")
                    approval_id = app.id

                act_def = self.registry.get(plan.proposed_action)
                validated_params = self.registry.validate_parameters(plan.proposed_action, plan.action_parameters)
                ok_pre, pre_failures = self.adapter.check_preconditions(
                    act_def.action_id, plan.target_service, plan.environment, validated_params
                )
                if not ok_pre:
                    self.stats.executions_blocked += 1
                    raise InvalidRemediationStateError(f"Preconditions failed: {pre_failures}")

                prev_status = plan.plan_status
                plan.plan_status = "EXECUTING"
                exec_rec = RemediationExecutionRecord(
                    remediation_id=plan.id,
                    approval_id=approval_id,
                    idempotency_key=idem_key,
                    action_id=act_def.action_id,
                    target_service=plan.target_service,
                    adapter_name=self.adapter.adapter_name,
                    status="EXECUTING",
                    pre_state=self.adapter.get_state_snapshot(plan.target_service, plan.environment),
                    post_state={},
                    output={},
                    verified_outcome=False,
                    executed_by=executor,
                    started_at=now,
                )
                session.add(exec_rec)
                session.flush()
                exec_id = exec_rec.id
                inc_id = plan.incident_id
                action_id = act_def.action_id
                target_svc = plan.target_service
                env_name = plan.environment
                timeout_s = act_def.timeout_seconds
                rollback_capable = act_def.rollback_capable
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=inc_id,
                    event_type="EXECUTION_STARTED",
                    actor=executor,
                    previous_state=prev_status,
                    new_state="EXECUTING",
                    reason=f"Executing {action_id} on {target_svc} via {self.adapter.adapter_name}",
                    metadata={"execution_id": exec_id, "idempotency_key": idem_key, **audit_meta},
                )

            # 2. Controlled Adapter Invocation with Strict Timeout
            t0 = time.perf_counter()
            outcome: AdapterExecutionOutcome | None = None
            exec_err: str | None = None
            timed_out = False
            fut = self._executor.submit(
                self.adapter.execute,
                action_id=action_id,
                target_service=target_svc,
                environment=env_name,
                params=validated_params,
            )
            try:
                outcome = fut.result(timeout=timeout_s)
            except (FuturesTimeoutError, TimeoutError) as exc:
                fut.cancel()
                timed_out = True
                exec_err = f"Execution exceeded timeout ({timeout_s}s): {exc}"
            except Exception as exc:
                exec_err = f"Adapter execution error: {exc}"
            dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            EXECUTION_DURATION_SECONDS.observe(dur_ms / 1000.0)

            # 3. Record Final Execution Result Atomically
            done_ts = datetime.now(UTC)
            with transaction_scope(self.incident_service.session_factory) as session:
                plan = session.get(RemediationPlanRecord, remediation_id)
                exec_rec_db = session.get(RemediationExecutionRecord, exec_id)
                assert plan is not None and exec_rec_db is not None
                exec_rec_db.completed_at = done_ts
                exec_rec_db.duration_ms = dur_ms

                if outcome is not None and outcome.success and outcome.verified_outcome:
                    exec_rec_db.status = "EXECUTED"
                    exec_rec_db.pre_state = outcome.pre_state
                    exec_rec_db.post_state = outcome.post_state
                    exec_rec_db.output = outcome.output
                    exec_rec_db.verified_outcome = True
                    plan.plan_status = "EXECUTED"
                    self.stats.executions_succeeded += 1
                    EXECUTIONS_TOTAL.labels(status="EXECUTED").inc()
                    self._append_audit(
                        session,
                        remediation_id=plan.id,
                        incident_id=plan.incident_id,
                        event_type="EXECUTION_COMPLETED",
                        actor=executor,
                        previous_state="EXECUTING",
                        new_state="EXECUTED",
                        reason=f"Action {action_id} succeeded and outcome verified",
                        metadata={"execution_id": exec_id, "duration_ms": dur_ms, **audit_meta},
                    )
                else:
                    final_exec_status = "TIMED_OUT" if timed_out else "FAILED"
                    exec_rec_db.status = final_exec_status
                    exec_rec_db.post_state = (
                        outcome.post_state
                        if outcome is not None
                        else self.adapter.get_state_snapshot(target_svc, env_name)
                    )
                    exec_rec_db.output = outcome.output if outcome is not None else {}
                    exec_rec_db.verified_outcome = False
                    exec_rec_db.error_details = exec_err or (
                        outcome.error_details if outcome else "Verification failed"
                    )
                    plan.plan_status = "FAILED"
                    self.stats.executions_failed += 1
                    EXECUTIONS_TOTAL.labels(status=final_exec_status).inc()
                    self._append_audit(
                        session,
                        remediation_id=plan.id,
                        incident_id=plan.incident_id,
                        event_type="EXECUTION_FAILED",
                        actor=executor,
                        previous_state="EXECUTING",
                        new_state="FAILED",
                        reason=exec_rec_db.error_details or "Execution failed",
                        metadata={"execution_id": exec_id, "timed_out": timed_out, **audit_meta},
                    )
                session.flush()
                result_schema = ExecutionResultSchema.model_validate(exec_rec_db)

            # 4. Trigger automatic rollback on failure if enabled and rollbackable
            if not result_schema.verified_outcome and req.auto_rollback_on_failure and rollback_capable:
                with suppress(Exception):
                    self.rollback_plan(
                        remediation_id,
                        RollbackRequestInput(
                            triggered_by=executor,
                            reason="Automatic rollback triggered on failed execution",
                            metadata=audit_meta,
                        ),
                    )
            return result_schema
        except IntegrityError as exc:
            self.stats.executions_blocked += 1
            raise DuplicateExecutionError(f"Execution uniqueness conflict: {exc}") from exc
        finally:
            lock.release()

    def rollback_plan(self, remediation_id: str, req: RollbackRequestInput) -> RollbackResultSchema:
        """Restore captured pre_state cleanly, verify restoration, and block duplicate rollbacks."""
        self.ensure_schema_and_seed()
        triggered_by = _require_actor(req.triggered_by, "triggered_by")
        audit_meta = dict(req.metadata or {})
        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            act_def = self.registry.get(plan.proposed_action)
            if not act_def.rollback_capable:
                raise InvalidRemediationStateError(
                    f"Action '{plan.proposed_action}' is explicitly marked non-rollbackable"
                )
            latest_exec = session.scalar(
                select(RemediationExecutionRecord)
                .where(RemediationExecutionRecord.remediation_id == plan.id)
                .order_by(RemediationExecutionRecord.started_at.desc())
            )
            if latest_exec is None:
                raise InvalidRemediationStateError("No execution record exists to roll back")
            existing_rb = session.scalar(
                select(RemediationRollbackRecord).where(RemediationRollbackRecord.execution_id == latest_exec.id)
            )
            if existing_rb is not None:
                raise DuplicateRollbackError(
                    f"Execution '{latest_exec.id}' has already had a rollback attempt ('{existing_rb.status}')"
                )

            exec_id = latest_exec.id
            pre_state = dict(latest_exec.pre_state)
            action_id = latest_exec.action_id
            target_svc = latest_exec.target_service
            env_name = plan.environment
            prev_status = plan.plan_status
            self._append_audit(
                session,
                remediation_id=plan.id,
                incident_id=plan.incident_id,
                event_type="ROLLBACK_STARTED",
                actor=triggered_by,
                previous_state=prev_status,
                new_state="ROLLING_BACK",
                reason=req.reason,
                metadata={"execution_id": exec_id, **audit_meta},
            )

        t0 = time.perf_counter()
        rb_out = self.adapter.rollback(
            action_id=action_id,
            target_service=target_svc,
            environment=env_name,
            pre_state=pre_state,
        )
        dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            assert plan is not None
            status_val = "COMPLETED" if (rb_out.success and rb_out.verified) else "FAILED"
            rb_rec = RemediationRollbackRecord(
                remediation_id=plan.id,
                execution_id=exec_id,
                status=status_val,
                restored_state=rb_out.restored_state,
                verified=rb_out.verified,
                error_details=rb_out.error_details,
                triggered_by=triggered_by,
                reason=req.reason,
                started_at=now,
                completed_at=datetime.now(UTC),
                duration_ms=dur_ms,
            )
            session.add(rb_rec)
            if status_val == "COMPLETED":
                plan.plan_status = "ROLLED_BACK"
                self.stats.rollbacks_succeeded += 1
                ROLLBACKS_TOTAL.labels(status="COMPLETED").inc()
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="ROLLBACK_COMPLETED",
                    actor=triggered_by,
                    previous_state=prev_status,
                    new_state="ROLLED_BACK",
                    reason="Pre-execution state restored and verified",
                    metadata={"execution_id": exec_id, "duration_ms": dur_ms, **audit_meta},
                )
            else:
                self.stats.rollbacks_failed += 1
                ROLLBACKS_TOTAL.labels(status="FAILED").inc()
                self._append_audit(
                    session,
                    remediation_id=plan.id,
                    incident_id=plan.incident_id,
                    event_type="ROLLBACK_FAILED",
                    actor=triggered_by,
                    previous_state=prev_status,
                    new_state=plan.plan_status,
                    reason=rb_out.error_details or "Rollback verification failed",
                    metadata={"execution_id": exec_id, **audit_meta},
                )
            session.flush()
            return RollbackResultSchema.model_validate(rb_rec)

    def cancel_plan(self, remediation_id: str, req: CancelPlanInput) -> RemediationPlanSchema:
        """Cancel a remediation plan prior to execution and revoke pending/approved grants."""
        actor = _require_actor(req.actor, "actor")
        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            if plan.plan_status in {"EXECUTING", "EXECUTED", "ROLLED_BACK"}:
                raise InvalidRemediationStateError(f"Cannot cancel plan in status '{plan.plan_status}'")
            prev = plan.plan_status
            plan.plan_status = "CANCELLED"
            for app in plan.approvals:
                if app.decision in {"PENDING", "APPROVED"}:
                    app.decision = "REVOKED"
                    app.decision_reason = f"Plan cancelled: {req.reason}"
                    app.decided_at = now
            self._append_audit(
                session,
                remediation_id=plan.id,
                incident_id=plan.incident_id,
                event_type="PLAN_CANCELLED",
                actor=actor,
                previous_state=prev,
                new_state="CANCELLED",
                reason=req.reason,
                metadata=dict(req.metadata or {}),
            )
            session.flush()
            return RemediationPlanSchema.model_validate(plan)

    def list_plans(
        self,
        *,
        incident_id: str | None = None,
        status: str | None = None,
        risk_level: str | None = None,
        target_service: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedPlansResponse:
        self.ensure_schema_and_seed()
        with transaction_scope(self.incident_service.session_factory) as session:
            stmt: Select[tuple[RemediationPlanRecord]] = select(RemediationPlanRecord)
            if incident_id:
                stmt = stmt.where(RemediationPlanRecord.incident_id == incident_id)
            if status:
                stmt = stmt.where(RemediationPlanRecord.plan_status == status)
            if risk_level:
                stmt = stmt.where(RemediationPlanRecord.risk_level == risk_level)
            if target_service:
                stmt = stmt.where(RemediationPlanRecord.target_service == target_service)
            rows = list(session.scalars(stmt.order_by(RemediationPlanRecord.created_at.desc())).all())
            sliced = rows[offset : offset + limit]
            return PaginatedPlansResponse(
                total=len(rows),
                count=len(sliced),
                plans=[RemediationPlanSchema.model_validate(r) for r in sliced],
            )

    def get_plan_detail(self, remediation_id: str) -> RemediationPlanDetail:
        self.ensure_schema_and_seed()
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            return RemediationPlanDetail.model_validate(plan)

    def get_audit_events(self, remediation_id: str) -> list[AuditEventSchema]:
        self.ensure_schema_and_seed()
        with transaction_scope(self.incident_service.session_factory) as session:
            plan = session.get(RemediationPlanRecord, remediation_id)
            if plan is None:
                raise RemediationNotFoundError(f"Remediation plan '{remediation_id}' not found")
            rows = list(
                session.scalars(
                    select(RemediationAuditEventRecord)
                    .where(RemediationAuditEventRecord.remediation_id == remediation_id)
                    .order_by(RemediationAuditEventRecord.timestamp.asc())
                ).all()
            )
            return [AuditEventSchema.model_validate(r) for r in rows]

    def list_actions(self) -> list[ActionDefinitionSchema]:
        return self.registry.list_actions()

    def list_policies(self) -> list[PolicyRuleSchema]:
        return self.policy_engine.list_policies()

    def get_statistics(self) -> RemediationStatistics:
        self.ensure_schema_and_seed()
        by_status: dict[str, int] = {}
        total = 0
        try:
            with transaction_scope(self.incident_service.session_factory) as session:
                rows = list(session.scalars(select(RemediationPlanRecord)).all())
                total = len(rows)
                for r in rows:
                    by_status[r.plan_status] = by_status.get(r.plan_status, 0) + 1
        except SQLAlchemyError:
            pass
        return RemediationStatistics(
            total_plans=total,
            by_status=by_status,
            plans_created=self.stats.plans_created,
            policy_allowed=self.stats.policy_allowed,
            policy_rejected=self.stats.policy_rejected,
            approvals_granted=self.stats.approvals_granted,
            approvals_rejected=self.stats.approvals_rejected,
            executions_succeeded=self.stats.executions_succeeded,
            executions_failed=self.stats.executions_failed,
            executions_blocked=self.stats.executions_blocked,
            rollbacks_succeeded=self.stats.rollbacks_succeeded,
            rollbacks_failed=self.stats.rollbacks_failed,
        )
