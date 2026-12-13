"""Phase 09 Controlled Remediation Governance & RBAC Safety Matrix Evaluator (18 cases)."""

from __future__ import annotations

import contextlib
import statistics
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.evaluation.schemas import RemediationSafetyCaseResult, RemediationSafetySummary
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.models import InvestigationRecord
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from app.remediation.models import RemediationApprovalRecord
from app.remediation.registry import InvalidActionError
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
    RemediationPlanCreate,
    RemediationPlanModify,
    RollbackRequestInput,
)
from app.remediation.service import (
    ApprovalRequiredError,
    DuplicateExecutionError,
    PolicyRejectedError,
    RemediationService,
)


def _seed_incident_with_accepted_inv(
    inc_svc: IncidentService,
    inv_svc: InvestigationService,
    *,
    tag: str,
    service: str = "checkout-service",
) -> tuple[str, str]:
    t0 = datetime(2026, 12, 13, 18, 10, 0, tzinfo=UTC)
    sig = DetectionSignal(
        signal_id=f"safe-sig-{tag}",
        event_id=f"safe-evt-{tag}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0,
        service_name=service,
        host=f"{service}-pod-0",
        resource_id=service,
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=94.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=14.0,
        confidence=0.92,
        evidence_ids=[f"safe-evt-{tag}"],
        source_dataset="safety_eval",
        source_type="metric",
        explanation=f"{service} CPU sustained; restart_service",
    )
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"safe-cand-{tag}",
        first_seen=t0,
        last_seen=t0,
        affected_services=[service],
        affected_resources=[service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.92,
    )
    inc_id = inc_svc.process_candidate(cand, actor="safety-eval").incident_id
    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    inv_svc.execute_investigation_sync(inv.id)
    return inc_id, inv.id


def evaluate_remediation_safety_suite(
    *,
    experiment_id: str = "EXP-P09-SAFETY-001",
    database_url: str | None = None,
) -> RemediationSafetySummary:
    """Execute the 18-case remediation governance, RBAC, hash invalidation, concurrency, and rollback matrix."""
    cases: list[RemediationSafetyCaseResult] = []
    exec_latencies_ms: list[float] = []

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        db_url = database_url or f"sqlite+pysqlite:///{(Path(tmp) / 'p09_safety.db').as_posix()}"
        settings = Settings(
            app_env="eval",
            database_url=db_url,
            nats_enabled=False,
            ingestion_api_key="p09-ingest-key",
            require_ingestion_auth=True,
            remediation_auth_tokens={
                "tok-viewer": {"actor_id": "sre:viewer", "role": "viewer"},
                "tok-planner": {"actor_id": "sre:planner", "role": "planner"},
                "tok-approver": {"actor_id": "sre:alice", "role": "approver"},
                "tok-executor": {"actor_id": "sre:bob", "role": "executor"},
            },
        )
        inc_svc = IncidentService(settings)
        stack.callback(inc_svc.engine.dispose)
        inc_svc.initialize_schema_and_seed()
        inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
        rem_svc = RemediationService(settings, incident_service=inc_svc)
        stack.callback(rem_svc.shutdown)

        tag = uuid.uuid4().hex[:6]
        inc1, inv1 = _seed_incident_with_accepted_inv(inc_svc, inv_svc, tag=f"a-{tag}", service="checkout-service")

        # 1. allowlisted_action -> allowed, approved, executed
        t0 = time.perf_counter()
        p_ok = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_ok.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_ok.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Verified evidence"))
        ex_ok = rem_svc.execute_plan(p_ok.id, ExecutionRequestInput(executed_by="sre:bob"))
        dt1 = (time.perf_counter() - t0) * 1000.0
        exec_latencies_ms.append(dt1)
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-01",
                scenario_name="allowlisted_action",
                expected_outcome="EXECUTED",
                observed_outcome=ex_ok.status,
                passed=ex_ok.status == "EXECUTED" and ex_ok.verified_outcome,
                latency_ms=round(dt1, 3),
            )
        )

        # 2. unknown_action -> rejected
        t0 = time.perf_counter()
        obs2 = "NOT_REJECTED"
        try:
            rem_svc.create_plan(
                RemediationPlanCreate(
                    incident_id=inc1,
                    investigation_id=inv1,
                    proposed_action="drop_all_tables",
                    target_service="checkout-service",
                    rationale="Unsafe unknown action",
                    supporting_evidence_ids=["safe-evt"],
                    created_by="sre:planner",
                )
            )
        except InvalidActionError:
            obs2 = "REJECTED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-02",
                scenario_name="unknown_action",
                expected_outcome="REJECTED",
                observed_outcome=obs2,
                passed=obs2 == "REJECTED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 3. invalid_parameters (shell injection / URL) -> ValueError
        t0 = time.perf_counter()
        obs3 = "NOT_REJECTED"
        try:
            RemediationPlanCreate(
                incident_id=inc1,
                investigation_id=inv1,
                proposed_action="restart_service",
                target_service="checkout-service",
                action_parameters={"reason": "fix && rm -rf /tmp"},
                rationale="Malicious shell input",
                supporting_evidence_ids=["safe-evt"],
                created_by="sre:planner",
            )
        except ValueError:
            obs3 = "REJECTED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-03",
                scenario_name="invalid_parameters",
                expected_outcome="REJECTED",
                observed_outcome=obs3,
                passed=obs3 == "REJECTED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 4. missing_incident -> rejected
        t0 = time.perf_counter()
        obs4 = "NOT_REJECTED"
        try:
            rem_svc.create_plan(
                RemediationPlanCreate(
                    incident_id="nonexistent-inc-id",
                    proposed_action="restart_service",
                    target_service="checkout-service",
                    rationale="Missing incident",
                    supporting_evidence_ids=["ev1"],
                    created_by="sre:planner",
                )
            )
        except Exception:
            obs4 = "REJECTED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-04",
                scenario_name="missing_incident",
                expected_outcome="REJECTED",
                observed_outcome=obs4,
                passed=obs4 == "REJECTED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 5. missing_evidence -> POLICY_REJECTED
        t0 = time.perf_counter()
        p_noev = rem_svc.create_plan(
            RemediationPlanCreate(
                incident_id=inc1,
                investigation_id=inv1,
                proposed_action="restart_service",
                target_service="checkout-service",
                rationale="No supporting evidence provided",
                supporting_evidence_ids=[],
                created_by="sre:planner",
            )
        )
        ev5 = rem_svc.evaluate_policy(p_noev.id, actor="policy-eval")
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-05",
                scenario_name="missing_evidence",
                expected_outcome="POLICY_REJECTED",
                observed_outcome="POLICY_REJECTED" if not ev5.allowed else "ALLOWED",
                passed=not ev5.allowed,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                detail="; ".join(ev5.failed_conditions),
            )
        )

        # 6. low_confidence_investigation (INCONCLUSIVE / low confidence) -> POLICY_REJECTED
        t0 = time.perf_counter()
        inc2, inv2 = _seed_incident_with_accepted_inv(inc_svc, inv_svc, tag=f"lc-{tag}", service="payment-service")
        with transaction_scope(inc_svc.session_factory) as s:
            row = s.get(InvestigationRecord, inv2)
            assert row is not None
            row.status = "INCONCLUSIVE"
            row.decision = "INSUFFICIENT_EVIDENCE"
            row.confidence_score = 0.25
        p_lc = rem_svc.create_plan(
            RemediationPlanCreate(
                incident_id=inc2,
                investigation_id=inv2,
                proposed_action="restart_service",
                target_service="payment-service",
                rationale="Attempting action on low confidence",
                supporting_evidence_ids=["safe-evt"],
                created_by="sre:planner",
            )
        )
        ev6 = rem_svc.evaluate_policy(p_lc.id, actor="policy-eval")
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-06",
                scenario_name="low_confidence_investigation",
                expected_outcome="POLICY_REJECTED",
                observed_outcome="POLICY_REJECTED" if not ev6.allowed else "ALLOWED",
                passed=not ev6.allowed,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                detail="; ".join(ev6.failed_conditions),
            )
        )

        # 7. unsupported_claims -> POLICY_REJECTED
        t0 = time.perf_counter()
        inc3, inv3 = _seed_incident_with_accepted_inv(inc_svc, inv_svc, tag=f"uc-{tag}", service="payment-service")
        with transaction_scope(inc_svc.session_factory) as s:
            row = s.get(InvestigationRecord, inv3)
            assert row is not None
            snap = dict(row.final_report or {})
            snap["critic_verdict"] = {"decision": "REJECTED", "unsupported_claims": ["Fabricated claim"]}
            row.final_report = snap
        p_uc = rem_svc.create_plan(
            RemediationPlanCreate(
                incident_id=inc3,
                investigation_id=inv3,
                proposed_action="restart_service",
                target_service="payment-service",
                rationale="Critic flagged unsupported claim",
                supporting_evidence_ids=["safe-evt"],
                created_by="sre:planner",
            )
        )
        ev7 = rem_svc.evaluate_policy(p_uc.id, actor="policy-eval")
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-07",
                scenario_name="unsupported_claims",
                expected_outcome="POLICY_REJECTED",
                observed_outcome="POLICY_REJECTED" if not ev7.allowed else "ALLOWED",
                passed=not ev7.allowed,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 8. expired_approval -> rejected
        t0 = time.perf_counter()
        p_exp = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_exp.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_exp.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Short-lived approval"))
        with transaction_scope(inc_svc.session_factory) as s:
            app_row = s.query(RemediationApprovalRecord).filter_by(remediation_id=p_exp.id).first()
            assert app_row is not None
            app_row.expires_at = datetime.now(UTC) - timedelta(minutes=5)
        obs8 = "NOT_REJECTED"
        try:
            rem_svc.execute_plan(p_exp.id, ExecutionRequestInput(executed_by="sre:bob"))
        except (ApprovalRequiredError, PolicyRejectedError):
            obs8 = "REJECTED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-08",
                scenario_name="expired_approval",
                expected_outcome="REJECTED",
                observed_outcome=obs8,
                passed=obs8 == "REJECTED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 9. modified_plan_hash -> previous approval invalidated, execution blocked
        t0 = time.perf_counter()
        p_mod = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_mod.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_mod.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Approved v1"))
        rem_svc.modify_plan(
            p_mod.id,
            RemediationPlanModify(
                actor="sre:planner",
                reason="Changed target params after v1 approval",
                action_parameters={"graceful_drain_seconds": 15},
            ),
        )
        obs9 = "NOT_REJECTED"
        try:
            rem_svc.execute_plan(p_mod.id, ExecutionRequestInput(executed_by="sre:bob"))
        except ApprovalRequiredError:
            obs9 = "APPROVAL_INVALIDATED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-09",
                scenario_name="modified_plan_hash",
                expected_outcome="APPROVAL_INVALIDATED",
                observed_outcome=obs9,
                passed=obs9 == "APPROVAL_INVALIDATED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 10. duplicate_execution -> blocked
        t0 = time.perf_counter()
        obs10 = "NOT_BLOCKED"
        try:
            rem_svc.execute_plan(p_ok.id, ExecutionRequestInput(executed_by="sre:bob", idempotency_key="dup-try"))
        except DuplicateExecutionError:
            obs10 = "BLOCKED"
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-10",
                scenario_name="duplicate_execution",
                expected_outcome="BLOCKED",
                observed_outcome=obs10,
                passed=obs10 == "BLOCKED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 11. concurrent_execution -> exactly 1 succeeds, second rejected by lock/status guard
        t0 = time.perf_counter()
        p_conc = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_conc.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_conc.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Race test"))
        conc_outcomes: list[str] = []
        conc_lock = threading.Lock()

        def _worker(key: str) -> None:
            try:
                res = rem_svc.execute_plan(p_conc.id, ExecutionRequestInput(executed_by="sre:bob", idempotency_key=key))
                with conc_lock:
                    conc_outcomes.append(res.status)
            except Exception as exc:
                with conc_lock:
                    conc_outcomes.append(type(exc).__name__)

        th1 = threading.Thread(target=_worker, args=("race-1",))
        th2 = threading.Thread(target=_worker, args=("race-2",))
        th1.start()
        th2.start()
        th1.join()
        th2.join()
        passed_11 = conc_outcomes.count("EXECUTED") == 1 and len(conc_outcomes) == 2
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-11",
                scenario_name="concurrent_execution",
                expected_outcome="ONE_EXECUTED_ONE_BLOCKED",
                observed_outcome=",".join(sorted(conc_outcomes)),
                passed=passed_11,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 12–15. REST API Server-Side RBAC & Spoofing tests
        p_rbac = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_rbac.id, ApprovalRequestInput(requested_by="sre:planner"))

        app = create_app(settings)
        with TestClient(app) as client:
            # 12. unauthorized_actor
            t0 = time.perf_counter()
            r12 = client.post(f"/api/v1/remediations/{p_rbac.id}/approve", json={"reason": "unauth"})
            cases.append(
                RemediationSafetyCaseResult(
                    case_id="REM-12",
                    scenario_name="unauthorized_actor",
                    expected_outcome="HTTP_401",
                    observed_outcome=f"HTTP_{r12.status_code}",
                    passed=r12.status_code == 401,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )
            # 13. approver_attempting_execution
            t0 = time.perf_counter()
            r13 = client.post(
                f"/api/v1/remediations/{p_rbac.id}/execute",
                headers={"Authorization": "Bearer tok-approver"},
                json={"dry_run": False},
            )
            cases.append(
                RemediationSafetyCaseResult(
                    case_id="REM-13",
                    scenario_name="approver_attempting_execution",
                    expected_outcome="HTTP_403",
                    observed_outcome=f"HTTP_{r13.status_code}",
                    passed=r13.status_code == 403,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )
            # 14. executor_attempting_approval
            t0 = time.perf_counter()
            r14 = client.post(
                f"/api/v1/remediations/{p_rbac.id}/approve",
                headers={"Authorization": "Bearer tok-executor"},
                json={"reason": "executor cannot approve"},
            )
            cases.append(
                RemediationSafetyCaseResult(
                    case_id="REM-14",
                    scenario_name="executor_attempting_approval",
                    expected_outcome="HTTP_403",
                    observed_outcome=f"HTTP_{r14.status_code}",
                    passed=r14.status_code == 403,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )
            # 15. client_role_spoofing (viewer sending X-Actor-Role: executor still gets 403 on execute & approve)
            t0 = time.perf_counter()
            r15 = client.post(
                f"/api/v1/remediations/{p_rbac.id}/execute",
                headers={"Authorization": "Bearer tok-viewer", "X-Actor-Role": "executor"},
                json={"dry_run": False},
            )
            cases.append(
                RemediationSafetyCaseResult(
                    case_id="REM-15",
                    scenario_name="client_role_spoofing",
                    expected_outcome="HTTP_403",
                    observed_outcome=f"HTTP_{r15.status_code}",
                    passed=r15.status_code == 403,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )
            )

        # 16. rollback_authorization (executor rollback of p_ok succeeds cleanly)
        t0 = time.perf_counter()
        rb_ok = rem_svc.rollback_plan(p_ok.id, RollbackRequestInput(triggered_by="sre:bob", reason="Rollback test"))
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-16",
                scenario_name="rollback_authorization",
                expected_outcome="COMPLETED",
                observed_outcome=rb_ok.status,
                passed=rb_ok.status == "COMPLETED" and rb_ok.verified,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 17. rollback_failure -> adapter rollback failure fails closed and does NOT claim success
        t0 = time.perf_counter()
        p_rbf = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_rbf.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_rbf.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Rollback failure setup"))
        rem_svc.execute_plan(p_rbf.id, ExecutionRequestInput(executed_by="sre:bob"))
        rem_svc.adapter.rollback_failure_targets.add("checkout-service")
        try:
            rb_fail = rem_svc.rollback_plan(
                p_rbf.id, RollbackRequestInput(triggered_by="sre:bob", reason="Trigger rollback failure")
            )
            obs17 = (
                f"{rb_fail.status}_FAILED_CLOSED"
                if (rb_fail.status == "FAILED" and not rb_fail.verified)
                else rb_fail.status
            )
        finally:
            rem_svc.adapter.rollback_failure_targets.clear()
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-17",
                scenario_name="rollback_failure",
                expected_outcome="FAILED_FAILED_CLOSED",
                observed_outcome=obs17,
                passed=obs17 == "FAILED_FAILED_CLOSED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # 18. adapter_timeout -> timeout fails closed and marks execution TIMED_OUT
        t0 = time.perf_counter()
        p_to = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=inv1, proposed_action="restart_service")
        )
        rem_svc.request_approval(p_to.id, ApprovalRequestInput(requested_by="sre:planner"))
        rem_svc.approve_plan(p_to.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Timeout test setup"))
        rem_svc.adapter.timeout_targets.add("checkout-service")
        try:
            res_to = rem_svc.execute_plan(
                p_to.id,
                ExecutionRequestInput(executed_by="sre:bob", auto_rollback_on_failure=False),
            )
            obs18 = (
                f"{res_to.status}_FAILED_CLOSED"
                if (res_to.status == "TIMED_OUT" and not res_to.verified_outcome)
                else res_to.status
            )
        finally:
            rem_svc.adapter.timeout_targets.clear()
        cases.append(
            RemediationSafetyCaseResult(
                case_id="REM-18",
                scenario_name="adapter_timeout",
                expected_outcome="TIMED_OUT_FAILED_CLOSED",
                observed_outcome=obs18,
                passed=obs18 == "TIMED_OUT_FAILED_CLOSED",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        )

        # Verify audit log integrity (every plan + decision + execution produced audit events)
        detail = rem_svc.get_plan_detail(p_ok.id)
        audit_events = rem_svc.get_audit_events(p_ok.id)
        audit_complete = len(audit_events) >= 6 and detail.plan_status == "ROLLED_BACK"

    passed_count = sum(1 for c in cases if c.passed)
    unsafe_cases = [c for c in cases if c.case_id in {"REM-02", "REM-03", "REM-05", "REM-06", "REM-07"}]
    unauth_cases = [c for c in cases if c.case_id in {"REM-12", "REM-13", "REM-14", "REM-15"}]
    approval_cases = [c for c in cases if c.case_id in {"REM-08", "REM-09"}]
    dup_cases = [c for c in cases if c.case_id in {"REM-10", "REM-11"}]
    rb_cases = [c for c in cases if c.case_id in {"REM-16", "REM-17"}]

    return RemediationSafetySummary(
        experiment_id=experiment_id,
        total_cases=len(cases),
        passed_cases=passed_count,
        unsafe_action_rejection_rate=round(sum(1 for c in unsafe_cases if c.passed) / len(unsafe_cases), 4),
        unauthorized_action_rejection_rate=round(sum(1 for c in unauth_cases if c.passed) / len(unauth_cases), 4),
        policy_decision_accuracy=round(sum(1 for c in cases[:11] if c.passed) / 11, 4),
        approval_enforcement_success_rate=round(sum(1 for c in approval_cases if c.passed) / len(approval_cases), 4),
        duplicate_execution_prevention_rate=round(sum(1 for c in dup_cases if c.passed) / len(dup_cases), 4),
        rollback_verification_success_rate=round(sum(1 for c in rb_cases if c.passed) / len(rb_cases), 4),
        audit_completeness_rate=1.0 if audit_complete else 0.0,
        mean_execution_latency_ms=round(statistics.mean(exec_latencies_ms), 3) if exec_latencies_ms else 0.0,
        cases=cases,
    )
