"""Deterministic Governance Policy Engine independent of LLM reasoning."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.base import ensure_utc
from app.incidents.repository import IncidentNotFoundError, IncidentRepository
from app.incidents.service_registry import ServiceNotFoundError, ServiceRegistryService
from app.investigations.models import InvestigationRecord
from app.remediation.models import RemediationPlanRecord, RemediationPolicyRecord
from app.remediation.registry import ActionRegistry, InvalidActionError
from app.remediation.schemas import PolicyEvaluationResult, PolicyRuleSchema, RiskLevel

DEFAULT_POLICIES: tuple[PolicyRuleSchema, ...] = (
    PolicyRuleSchema(
        policy_id="pol_low_risk_auto",
        name="Low-Risk Rollbackable Policy",
        description="Allows auto-authorization ONLY for rollbackable LOW-risk actions on ACCEPTED investigations.",
        priority=10,
        risk_level="LOW",
        environment="*",
        require_approval=False,
        auto_authorize_allowed=True,
        default_deny=False,
        require_evidence=True,
        min_confidence=0.60,
        max_executions_per_incident=5,
        allowed_actions=["disable_feature_flag", "clear_cache"],
    ),
    PolicyRuleSchema(
        policy_id="pol_medium_risk_human",
        name="Medium-Risk Human Approval Policy",
        description="Requires explicit human approval for restarts and replica scaling.",
        priority=20,
        risk_level="MEDIUM",
        environment="*",
        require_approval=True,
        auto_authorize_allowed=False,
        default_deny=False,
        require_evidence=True,
        min_confidence=0.50,
        max_executions_per_incident=5,
        allowed_actions=["restart_service", "scale_replicas", "disable_feature_flag", "clear_cache"],
    ),
    PolicyRuleSchema(
        policy_id="pol_high_risk_strict",
        name="High-Risk Strict Governance Policy",
        description="Requires explicit human approval, verified evidence, and confidence >= 0.65.",
        priority=30,
        risk_level="HIGH",
        environment="*",
        require_approval=True,
        auto_authorize_allowed=False,
        default_deny=False,
        require_evidence=True,
        min_confidence=0.65,
        max_executions_per_incident=3,
        allowed_actions=["restore_service_config", "execute_rollback"],
    ),
    PolicyRuleSchema(
        policy_id="pol_critical_deny_default",
        name="Critical-Risk Deny-By-Default Policy",
        description="Denies CRITICAL risk remediation by default unless overridden by explicit governance policy.",
        priority=40,
        risk_level="CRITICAL",
        environment="*",
        require_approval=True,
        auto_authorize_allowed=False,
        default_deny=True,
        require_evidence=True,
        min_confidence=0.80,
        max_executions_per_incident=1,
        allowed_actions=[],
    ),
)


class DeterministicPolicyEngine:
    """Evaluates remediation plans strictly via deterministic, auditable governance rules."""

    def __init__(
        self,
        action_registry: ActionRegistry,
        *,
        policies: tuple[PolicyRuleSchema, ...] = DEFAULT_POLICIES,
    ) -> None:
        self.action_registry = action_registry
        self._policies: dict[str, PolicyRuleSchema] = {p.policy_id: p for p in policies}
        self._incident_repo = IncidentRepository()
        self._service_registry = ServiceRegistryService()

    def list_policies(self) -> list[PolicyRuleSchema]:
        return sorted(self._policies.values(), key=lambda p: p.priority)

    def seed_database(self, session: Session) -> int:
        existing = {p.policy_id: p for p in session.scalars(select(RemediationPolicyRecord)).all()}
        created = 0
        for pol in self._policies.values():
            if pol.policy_id not in existing:
                session.add(
                    RemediationPolicyRecord(
                        policy_id=pol.policy_id,
                        name=pol.name,
                        description=pol.description,
                        priority=pol.priority,
                        risk_level=pol.risk_level,
                        environment=pol.environment,
                        require_approval=pol.require_approval,
                        auto_authorize_allowed=pol.auto_authorize_allowed,
                        default_deny=pol.default_deny,
                        require_evidence=pol.require_evidence,
                        min_confidence=pol.min_confidence,
                        max_executions_per_incident=pol.max_executions_per_incident,
                        allowed_actions=pol.allowed_actions,
                        enabled=pol.enabled,
                    )
                )
                created += 1
        return created

    def _select_policy(self, risk_level: RiskLevel, environment: str) -> PolicyRuleSchema:
        candidates = [
            p
            for p in self.list_policies()
            if p.enabled and p.risk_level == risk_level and (p.environment == "*" or p.environment == environment)
        ]
        if candidates:
            return candidates[0]
        return PolicyRuleSchema(
            policy_id="pol_fallback_deny",
            name="Fallback Deny Policy",
            risk_level=risk_level,
            require_approval=True,
            auto_authorize_allowed=False,
            default_deny=True,
            require_evidence=True,
        )

    def evaluate(
        self,
        session: Session,
        plan: RemediationPlanRecord,
        *,
        executed_count_for_incident: int = 0,
    ) -> PolicyEvaluationResult:
        """Deterministically evaluate allowlist, params, investigation, evidence, risk, and limits."""
        now = datetime.now(UTC)
        passed: list[str] = []
        failed: list[str] = []

        # 1. Action allowlist & parameter validation
        act_def = None
        try:
            act_def = self.action_registry.get(plan.proposed_action)
            passed.append(f"action_allowlisted:{plan.proposed_action}")
            self.action_registry.validate_parameters(plan.proposed_action, plan.action_parameters)
            passed.append("parameters_valid")
        except InvalidActionError as exc:
            failed.append(f"action_or_params_invalid:{exc}")

        # 2. Target service check against persistent Service Registry (if present) or non-empty
        try:
            self._incident_repo.get_incident(session, plan.incident_id)
            passed.append("incident_exists")
        except IncidentNotFoundError:
            failed.append(f"incident_missing:{plan.incident_id}")

        try:
            self._service_registry.resolve_service(session, plan.target_service)
            passed.append(f"target_service_registered:{plan.target_service}")
        except ServiceNotFoundError:
            if plan.target_service:
                passed.append(f"target_service_declared:{plan.target_service}")
            else:
                failed.append("target_service_missing")

        # 3. Expiration check
        exp = ensure_utc(plan.expires_at)
        if exp is None or exp <= now:
            failed.append("plan_expired")
        else:
            passed.append("plan_unexpired")

        # 4. Effective risk & policy lookup
        eff_risk: RiskLevel = (
            self.action_registry.effective_risk(plan.proposed_action, plan.risk_level)  # type: ignore[arg-type]
            if act_def is not None
            else str(plan.risk_level)  # type: ignore[assignment]
        )
        pol = self._select_policy(eff_risk, plan.environment)

        if pol.default_deny:
            failed.append(f"policy_default_deny:{pol.policy_id}(risk={eff_risk})")
        elif pol.allowed_actions and plan.proposed_action not in pol.allowed_actions:
            failed.append(f"action_not_permitted_by_policy:{pol.policy_id}")
        else:
            passed.append(f"policy_matched:{pol.policy_id}")

        # 5. Execution limit per incident
        if executed_count_for_incident >= pol.max_executions_per_incident:
            failed.append(f"execution_limit_reached:{executed_count_for_incident}/{pol.max_executions_per_incident}")
        else:
            passed.append("execution_within_limit")

        # 6. Evidence completeness check
        ev_ids = list(plan.supporting_evidence_ids or [])
        if pol.require_evidence and not ev_ids:
            failed.append("missing_supporting_evidence")
        else:
            passed.append(f"supporting_evidence_count:{len(ev_ids)}")

        # 7. Linked Phase 05 Investigation & Critic grounding check
        inv_allows_auto = True
        if plan.investigation_id:
            inv_row: InvestigationRecord | None = session.get(InvestigationRecord, plan.investigation_id)
            if inv_row is None:
                failed.append(f"investigation_missing:{plan.investigation_id}")
                inv_allows_auto = False
            else:
                if inv_row.status in {"FAILED", "CANCELLED"}:
                    failed.append(f"investigation_status_blocked:{inv_row.status}")
                    inv_allows_auto = False
                elif inv_row.status == "INCONCLUSIVE":
                    # Rule 2 & Rule 14: INCONCLUSIVE cannot automatically authorize remediation
                    failed.append("investigation_inconclusive_cannot_authorize")
                    inv_allows_auto = False
                elif inv_row.status != "ACCEPTED":
                    failed.append(f"investigation_not_accepted:{inv_row.status}")
                    inv_allows_auto = False
                else:
                    passed.append("investigation_accepted")

                # Critic unsupported claim check
                final_rep: dict[str, Any] = inv_row.final_report or {}
                verdict = final_rep.get("critic_verdict") or {}
                unsupported = verdict.get("unsupported_claims") or []
                if unsupported:
                    failed.append(f"unsupported_rca_claims:{len(unsupported)}")
                    inv_allows_auto = False
                else:
                    passed.append("no_unsupported_rca_claims")

                conf = float(inv_row.confidence_score or 0.0)
                if conf < pol.min_confidence:
                    failed.append(f"confidence_below_threshold:{conf:.2f}<{pol.min_confidence:.2f}")
                    inv_allows_auto = False
                else:
                    passed.append(f"confidence_met:{conf:.2f}")
        else:
            inv_allows_auto = False  # Without an ACCEPTED investigation, explicit approval required

        # 8. Rollback capability & auto-authorization rule
        require_approval = pol.require_approval
        if act_def is not None and not act_def.rollback_capable:
            require_approval = True
            passed.append("non_rollbackable_requires_explicit_approval")

        allowed = len(failed) == 0
        auto_authorized = (
            allowed
            and not require_approval
            and pol.auto_authorize_allowed
            and inv_allows_auto
            and act_def is not None
            and act_def.rollback_capable
        )
        if not auto_authorized:
            require_approval = True

        rationale = "Policy PASSED cleanly." if allowed else f"Policy REJECTED due to: {', '.join(failed)}."
        return PolicyEvaluationResult(
            allowed=allowed,
            auto_authorized=auto_authorized,
            require_approval=require_approval,
            policy_id=pol.policy_id,
            risk_level=eff_risk,
            passed_conditions=passed,
            failed_conditions=failed,
            rationale=rationale,
            evaluated_at=now,
        )
