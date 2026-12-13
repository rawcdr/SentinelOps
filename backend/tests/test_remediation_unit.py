"""Unit & FastAPI REST API tests covering Phase 06 scenarios 1–21 (SQLite + simulator adapter)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from app.remediation.models import RemediationAuditEventRecord, RemediationPlanRecord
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
    DuplicateRollbackError,
    RemediationService,
)
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select


def _sqlite_settings(tmp_path: Path, *, require_ingestion_auth: bool = True) -> Settings:
    db_file = tmp_path / "phase06_unit.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
        nats_enabled=False,
        ingestion_api_key="phase06-key",
        require_ingestion_auth=require_ingestion_auth,
        remediation_auth_tokens={
            "tok-viewer": {"actor_id": "user:viewer-1", "role": "viewer"},
            "tok-planner": {"actor_id": "user:planner-sam", "role": "planner"},
            "tok-approver": {"actor_id": "user:approver-alice", "role": "approver"},
            "tok-executor": {"actor_id": "user:executor-carol", "role": "executor"},
        },
        remediation_token_secret="unit-test-local-remediation-hmac-secret-32",
    )


def _setup_incident_and_investigation(
    inc_svc: IncidentService,
    inv_svc: InvestigationService,
    *,
    tag: str = "1",
    hallucinate: bool = False,
    fail_ollama: bool = False,
    empty_evidence: bool = False,
) -> tuple[str, str, list[str]]:
    t0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    if empty_evidence:
        from app.incidents.models import IncidentRecord

        with transaction_scope(inc_svc.session_factory) as s:
            row = IncidentRecord(
                incident_number=f"INC-REM-EMP-{tag}",
                fingerprint=f"fp-rem-emp-{tag}",
                title="Empty telemetry incident",
                status="OPEN",
                severity="MEDIUM",
                confidence=0.2,
                primary_service="checkout-service",
                affected_services=["checkout-service"],
                first_seen_at=t0,
                last_seen_at=t0,
                source_candidate_id=f"cand-rem-emp-{tag}",
            )
            s.add(row)
            s.flush()
            inc_id = row.id
        ev_ids: list[str] = []
    else:
        sig = DetectionSignal(
            signal_id=f"rem-sig-{tag}",
            event_id=f"rem-evt-{tag}",
            detector_id="rule_cpu_sustained",
            detector_type="rule",
            timestamp=t0,
            service_name="checkout-service",
            host="node-1",
            resource_id="checkout-service",
            anomaly_type="cpu_saturation",
            severity="HIGH",
            observed_value=92.0,
            expected_value=25.0,
            threshold=80.0,
            deviation=12.0,
            confidence=0.88,
            evidence_ids=[f"rem-evt-{tag}"],
            source_dataset="live_simulation",
            source_type="metric",
            explanation="checkout-service high CPU saturation; scale replicas or disable flag",
        )
        cand = CorrelatedIncidentCandidate(
            candidate_id=f"rem-cand-{tag}",
            first_seen=t0,
            last_seen=t0,
            affected_services=["checkout-service"],
            affected_resources=["checkout-service"],
            detection_signals=[sig],
            related_event_ids=[sig.event_id],
            correlation_reasons=["rule_cpu_sustained"],
            probable_symptoms=["cpu_saturation"],
            severity="HIGH",
            confidence=0.88,
            status="OPEN",
        )
        inc_id = inc_svc.process_candidate(cand).incident_id
        ev_ids = [e.id for e in inc_svc.get_evidence(inc_id).evidence]

    inv_svc.set_llm(
        MockInvestigationLLM(
            hallucinate_unsupported_claim=hallucinate,
            simulate_ollama_unavailable=fail_ollama,
        )
    )
    sum_inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id, allow_duplicate=True))
    det = inv_svc.execute_investigation_sync(sum_inv.id)
    return inc_id, det.id, ev_ids


def test_investigation_gating_policy_and_unsafe_input_rejection(tmp_path: Path) -> None:
    """Scenarios 1-7: valid proposal, INCONCLUSIVE/FAILED/unsupported blocks, disallowed action/params."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)

    # Scenario 1 & 5: Valid ACCEPTED investigation creates valid proposal and passes policy
    inc_ok, inv_ok, ev_ok = _setup_incident_and_investigation(inc_svc, inv_svc, tag="ok")
    plan_ok = rem_svc.create_plan_from_investigation(FromInvestigationRequest(investigation_id=inv_ok))
    assert plan_ok.plan_status == "DRAFT"
    pol_ok = rem_svc.evaluate_policy(plan_ok.id)
    assert pol_ok.allowed and pol_ok.require_approval  # MEDIUM risk requires human approval

    # Low-risk rollbackable action WITH accepted investigation may auto-authorize
    low_plan = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_ok,
            investigation_id=inv_ok,
            proposed_action="disable_feature_flag",
            target_service="checkout-service",
            action_parameters={"flag_name": "new_checkout_flow"},
            rationale="Disable experimental checkout flag reducing CPU saturation",
            supporting_evidence_ids=ev_ok,
        )
    )
    pol_low = rem_svc.evaluate_policy(low_plan.id)
    assert pol_low.allowed and pol_low.auto_authorized

    # Non-rollbackable LOW action (clear_cache) enforces stricter explicit approval requirement
    cache_plan = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_ok,
            investigation_id=inv_ok,
            proposed_action="clear_cache",
            target_service="checkout-service",
            action_parameters={"namespace": "pricing", "max_entries": 100},
            rationale="Flush stale pricing cache safely",
            supporting_evidence_ids=ev_ok,
        )
    )
    pol_cache = rem_svc.evaluate_policy(cache_plan.id)
    assert pol_cache.allowed and pol_cache.require_approval and not pol_cache.auto_authorized

    # Scenario 2: INCONCLUSIVE investigation blocked from auto-authorizing/remediating
    inc_emp, inv_emp, _ = _setup_incident_and_investigation(inc_svc, inv_svc, tag="emp", empty_evidence=True)
    p_emp = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_emp,
            investigation_id=inv_emp,
            proposed_action="disable_feature_flag",
            target_service="checkout-service",
            action_parameters={"flag_name": "new_checkout_flow"},
            rationale="Attempt remediation under empty/inconclusive evidence",
            supporting_evidence_ids=[],
        )
    )
    verdict_emp = rem_svc.evaluate_policy(p_emp.id)
    assert not verdict_emp.allowed and not verdict_emp.auto_authorized

    # Scenario 3: FAILED investigation blocks remediation
    inc_fail, inv_fail, ev_fail = _setup_incident_and_investigation(inc_svc, inv_svc, tag="fail", fail_ollama=True)
    p_fail = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_fail,
            investigation_id=inv_fail,
            proposed_action="restart_service",
            target_service="checkout-service",
            action_parameters={"reason": "Attempt restart from failed investigation"},
            rationale="Attempt remediation after failed investigation",
            supporting_evidence_ids=ev_fail,
        )
    )
    verdict_fail = rem_svc.evaluate_policy(p_fail.id)
    assert not verdict_fail.allowed and "investigation_status_blocked:FAILED" in verdict_fail.failed_conditions

    # Scenario 4: Unsupported RCA claims block remediation
    inc_hal, inv_hal, ev_hal = _setup_incident_and_investigation(inc_svc, inv_svc, tag="hal", hallucinate=True)
    p_hal = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_hal,
            investigation_id=inv_hal,
            proposed_action="restart_service",
            target_service="checkout-service",
            action_parameters={"reason": "Attempt restart with hallucinated RCA"},
            rationale="Attempt remediation under unsupported critic claims",
            supporting_evidence_ids=ev_hal,
        )
    )
    verdict_hal = rem_svc.evaluate_policy(p_hal.id)
    assert not verdict_hal.allowed and any("unsupported_rca_claims" in f for f in verdict_hal.failed_conditions)

    # Scenario 6 & 7: Disallowed actions, shell/URL injections, and out-of-range parameters rejected
    with pytest.raises(InvalidActionError):
        rem_svc.create_plan(
            RemediationPlanCreate(
                incident_id=inc_ok,
                proposed_action="exec_shell_cmd",
                target_service="checkout-service",
                rationale="Disallowed arbitrary action test",
                supporting_evidence_ids=ev_ok,
            )
        )
    with pytest.raises(ValidationError):
        RemediationPlanCreate(
            incident_id=inc_ok,
            proposed_action="restart_service",
            target_service="checkout-service",
            action_parameters={"reason": "bad; rm -rf /"},
            rationale="Shell injection probe",
        )
    with pytest.raises(InvalidActionError):
        rem_svc.create_plan(
            RemediationPlanCreate(
                incident_id=inc_ok,
                proposed_action="scale_replicas",
                target_service="checkout-service",
                action_parameters={"replicas": 500},
                rationale="Exceed replica cap",
                supporting_evidence_ids=ev_ok,
            )
        )

    # CRITICAL risk denied by default unless explicit governance override exists
    crit_plan = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_ok,
            investigation_id=inv_ok,
            proposed_action="restore_service_config",
            target_service="checkout-service",
            action_parameters={"config_version": "v1.4.0"},
            rationale="Critical emergency rollback config",
            supporting_evidence_ids=ev_ok,
            risk_level="CRITICAL",
        )
    )
    crit_verdict = rem_svc.evaluate_policy(crit_plan.id)
    assert not crit_verdict.allowed and any("policy_default_deny" in f for f in crit_verdict.failed_conditions)


def test_approval_invalidation_execution_rollback_and_audit(tmp_path: Path) -> None:
    """Scenarios 8-18, 20: approvals, expiry, plan edit revocation, timeouts, failures, rollback, append-only."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)
    inc_id, inv_id, ev_ids = _setup_incident_and_investigation(inc_svc, inv_svc, tag="flow")

    # Scenario 8 & 9: HIGH-risk action missing approval blocks execution
    plan = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_id,
            investigation_id=inv_id,
            proposed_action="restore_service_config",
            target_service="checkout-service",
            action_parameters={"config_version": "v1.4.0"},
            rationale="Restore known-good service configuration",
            supporting_evidence_ids=ev_ids,
            risk_level="HIGH",
        )
    )
    with pytest.raises(ApprovalRequiredError):
        rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="operator:alice"))

    # Scenario 10: Rejected approval blocks execution
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="operator:alice"))
    rem_svc.reject_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:bob", reason="Wait for peak check"))
    with pytest.raises(ApprovalRequiredError):
        rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="operator:alice"))

    # Scenario 11: Expired approval blocks execution
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="operator:alice", ttl_seconds=60))
    rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:bob", reason="Approved briefly"))
    with transaction_scope(inc_svc.session_factory) as s:
        p_row = s.get(RemediationPlanRecord, plan.id)
        assert p_row is not None
        p_row.approvals[-1].expires_at = datetime.now(UTC) - timedelta(seconds=5)
    with pytest.raises(ApprovalRequiredError, match="expired"):
        rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="operator:alice"))

    # Reset plan back to DRAFT via modification & Scenario 12: modify invalidates prior active approval
    plan2 = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_id,
            investigation_id=inv_id,
            proposed_action="scale_replicas",
            target_service="checkout-service",
            action_parameters={"replicas": 4},
            rationale="Scale replicas cleanly",
            supporting_evidence_ids=ev_ids,
        )
    )
    rem_svc.request_approval(plan2.id, ApprovalRequestInput(requested_by="operator:alice"))
    rem_svc.approve_plan(plan2.id, ApprovalDecisionInput(reviewed_by="lead:bob", reason="Approved v1"))
    modified = rem_svc.modify_plan(
        plan2.id,
        RemediationPlanModify(
            action_parameters={"replicas": 6},
            actor="operator:alice",
            reason="Bump to 6 replicas",
        ),
    )
    assert modified.plan_version == 2 and modified.plan_status == "DRAFT"
    with pytest.raises(ApprovalRequiredError):
        rem_svc.execute_plan(plan2.id, ExecutionRequestInput(executed_by="operator:alice"))

    # Scenario 13 & 14: Valid approval -> execution succeeds; duplicate execution prevented
    rem_svc.request_approval(plan2.id, ApprovalRequestInput(requested_by="operator:alice"))
    rem_svc.approve_plan(plan2.id, ApprovalDecisionInput(reviewed_by="lead:bob", reason="Approved v2"))
    exec_res = rem_svc.execute_plan(
        plan2.id, ExecutionRequestInput(executed_by="operator:alice", idempotency_key="idem-scale-1")
    )
    assert exec_res.status == "EXECUTED" and exec_res.verified_outcome
    assert exec_res.pre_state["replicas"] == 2 and exec_res.post_state["replicas"] == 6
    with pytest.raises(DuplicateExecutionError):
        rem_svc.execute_plan(
            plan2.id, ExecutionRequestInput(executed_by="operator:alice", idempotency_key="idem-scale-2")
        )

    # Scenario 17: Rollback restores simulated replicas=2 and prevents repeated rollback
    rb = rem_svc.rollback_plan(
        plan2.id, RollbackRequestInput(triggered_by="operator:alice", reason="Revert scaling test")
    )
    assert rb.status == "COMPLETED" and rb.verified and rb.restored_state["replicas"] == 2
    assert rem_svc.adapter.get_state_snapshot("checkout-service")["replicas"] == 2
    with pytest.raises(DuplicateRollbackError):
        rem_svc.rollback_plan(plan2.id, RollbackRequestInput(triggered_by="operator:alice", reason="Second attempt"))

    # Scenario 15 & 18: Timeout & Failed execution & Failed rollback recorded honestly
    plan_to = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_id,
            investigation_id=inv_id,
            proposed_action="restart_service",
            target_service="timeout-svc",
            action_parameters={"reason": "Timeout test"},
            supporting_evidence_ids=ev_ids,
            rationale="Test adapter timeout",
        )
    )
    rem_svc.request_approval(plan_to.id, ApprovalRequestInput(requested_by="op"))
    rem_svc.approve_plan(plan_to.id, ApprovalDecisionInput(reviewed_by="lead", reason="Approved timeout test"))
    rem_svc.adapter.timeout_targets.add("timeout-svc")
    res_to = rem_svc.execute_plan(plan_to.id, ExecutionRequestInput(executed_by="op", auto_rollback_on_failure=False))
    assert res_to.status == "TIMED_OUT" and not res_to.verified_outcome

    # Failed rollback keeps status honest
    rem_svc.adapter.rollback_failure_targets.add("timeout-svc")
    rb_fail = rem_svc.rollback_plan(plan_to.id, RollbackRequestInput(triggered_by="op", reason="Trigger rb fail"))
    assert rb_fail.status == "FAILED" and not rb_fail.verified

    # Scenario 16: Adapter failure action recorded honestly
    plan_fail = rem_svc.create_plan(
        RemediationPlanCreate(
            incident_id=inc_id,
            investigation_id=inv_id,
            proposed_action="restore_service_config",
            target_service="checkout-service",
            action_parameters={"config_version": "v1.4.0"},
            supporting_evidence_ids=ev_ids,
            rationale="Simulate failure",
        )
    )
    rem_svc.request_approval(plan_fail.id, ApprovalRequestInput(requested_by="op"))
    rem_svc.approve_plan(plan_fail.id, ApprovalDecisionInput(reviewed_by="lead", reason="Approved failure test"))
    rem_svc.adapter.failure_actions.add("restore_service_config")
    res_fail = rem_svc.execute_plan(
        plan_fail.id, ExecutionRequestInput(executed_by="op", auto_rollback_on_failure=False)
    )
    assert res_fail.status == "FAILED" and not res_fail.verified_outcome

    # Scenario 20: Audit trail strictly append-only
    with pytest.raises(ValueError, match="append-only"), transaction_scope(inc_svc.session_factory) as s:
        aud = s.scalars(select(RemediationAuditEventRecord)).first()
        assert aud is not None
        aud.reason = "Tampered audit"
        s.flush()


def test_remediation_rest_api_auth_roles_and_cancellation(tmp_path: Path) -> None:
    """Scenarios 19 & REST API endpoints + server-side RBAC + cancellation."""
    settings = _sqlite_settings(tmp_path)
    app = create_app(settings)
    inc_svc: IncidentService = app.state.incident_service
    inv_svc: InvestigationService = app.state.investigation_service
    inc_svc.initialize_schema_and_seed()
    inc_id, inv_id, ev_ids = _setup_incident_and_investigation(inc_svc, inv_svc, tag="api")

    viewer_h = {"Authorization": "Bearer tok-viewer"}
    planner_h = {"Authorization": "Bearer tok-planner"}
    approver_h = {"Authorization": "Bearer tok-approver"}
    executor_h = {"Authorization": "Bearer tok-executor"}

    with TestClient(app) as client:
        # Unauthenticated read rejected; authenticated viewer can read
        assert client.get("/api/v1/remediations/actions").status_code == 401
        assert len(client.get("/api/v1/remediations/actions", headers=viewer_h).json()) == 6
        assert len(client.get("/api/v1/remediations/policies", headers=viewer_h).json()) == 4

        created = client.post(
            "/api/v1/remediations/from-investigation",
            headers=planner_h,
            json={"investigation_id": inv_id},
        )
        assert created.status_code == 201 and created.json()["created_by"] == "user:planner-sam"
        rem_id = created.json()["id"]

        assert client.post(f"/api/v1/remediations/{rem_id}/evaluate", headers=planner_h).status_code == 200
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/request-approval",
                headers=planner_h,
                json={},
            ).status_code
            == 200
        )

        # Unauthenticated -> 401; viewer + spoofed X-Actor-Role -> 403; LLM actor payload -> 422
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/approve",
                json={"reviewed_by": "bob", "reason": "No token"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/approve",
                headers={**viewer_h, "X-Actor-Role": "approver"},
                json={"reason": "Viewer cannot escalate via X-Actor-Role"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/approve",
                headers=approver_h,
                json={"reviewed_by": "llm_rca_agent", "reason": "Self-approve"},
            ).status_code
            == 422
        )

        # Authorized approver approves -> separate authorized executor executes
        app_resp = client.post(
            f"/api/v1/remediations/{rem_id}/approve",
            headers=approver_h,
            json={"reason": "Approved via trusted server role"},
        )
        assert app_resp.status_code == 200 and app_resp.json()["reviewed_by"] == "user:approver-alice"

        exec_resp = client.post(
            f"/api/v1/remediations/{rem_id}/execute",
            headers=executor_h,
            json={},
        )
        assert exec_resp.status_code == 200 and exec_resp.json()["executed_by"] == "user:executor-carol"
        assert len(client.get(f"/api/v1/remediations/{rem_id}/audit", headers=viewer_h).json()) >= 5
        assert client.get(f"/api/v1/remediations/{rem_id}/policy", headers=viewer_h).status_code == 200
        assert client.get("/api/v1/remediations/statistics", headers=viewer_h).json()["executions_succeeded"] == 1
        assert "sentinelops_remediation_executions_total" in client.get("/metrics").text

        # Cancel flow on fresh plan (viewer denied, planner allowed)
        p2 = client.post(
            "/api/v1/remediations/",
            headers=planner_h,
            json={
                "incident_id": inc_id,
                "proposed_action": "clear_cache",
                "target_service": "checkout-service",
                "action_parameters": {"namespace": "pricing"},
                "rationale": "Cancel probe",
                "supporting_evidence_ids": ev_ids,
            },
        ).json()["id"]
        assert (
            client.post(
                f"/api/v1/remediations/{p2}/cancel",
                headers={**viewer_h, "X-Actor-Role": "admin"},
                json={"reason": "Viewer cannot cancel"},
            ).status_code
            == 403
        )
        can = client.post(
            f"/api/v1/remediations/{p2}/cancel",
            headers=planner_h,
            json={"reason": "No longer needed"},
        )
        assert can.status_code == 200 and can.json()["plan_status"] == "CANCELLED"


def test_remediation_authorization_identity_and_separation_of_duties(tmp_path: Path) -> None:
    """Security patch verification: mandatory tests 1-9 (server identity, RBAC separation, no spoof/escalation)."""
    from app.remediation.auth import sign_remediation_token

    # Even if require_ingestion_auth=False, remediation APIs MUST fail closed and never trust ingestion keys
    settings = _sqlite_settings(tmp_path, require_ingestion_auth=False)
    app = create_app(settings)
    inc_svc: IncidentService = app.state.incident_service
    inv_svc: InvestigationService = app.state.investigation_service
    inc_svc.initialize_schema_and_seed()
    inc_id, inv_id, ev_ids = _setup_incident_and_investigation(inc_svc, inv_svc, tag="sec")

    viewer_h = {"Authorization": "Bearer tok-viewer"}
    planner_h = {"Authorization": "Bearer tok-planner"}
    approver_h = {"Authorization": "Bearer tok-approver"}
    executor_h = {"Authorization": "Bearer tok-executor"}
    ingestion_only_h = {"X-API-Key": "phase06-key", "X-Actor-Role": "sre-approver"}

    # Signed bearer token verification for local dev
    assert settings.remediation_token_secret is not None
    signed_approver = sign_remediation_token(
        actor_id="user:lead-signed",
        role="approver",
        secret=settings.remediation_token_secret,
    )
    signed_approver_h = {"Authorization": f"Bearer {signed_approver}"}

    with TestClient(app) as client:
        plan_resp = client.post(
            "/api/v1/remediations/",
            headers=planner_h,
            json={
                "incident_id": inc_id,
                "investigation_id": inv_id,
                "proposed_action": "scale_replicas",
                "target_service": "checkout-service",
                "action_parameters": {"replicas": 4},
                "rationale": "Scale out during high CPU load",
                "supporting_evidence_ids": ev_ids,
                "created_by": "spoofed-creator",
            },
        )
        assert plan_resp.status_code == 201
        assert plan_resp.json()["created_by"] == "user:planner-sam"
        rem_id = plan_resp.json()["id"]

        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/request-approval",
                headers=planner_h,
                json={"requested_by": "spoofed-requester"},
            ).status_code
            == 200
        )

        # 1. Unauthenticated approval is rejected (no token, bad token, and ingestion-key-only)
        assert client.post(f"/api/v1/remediations/{rem_id}/approve", json={"reason": "Missing auth"}).status_code == 401
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/approve",
                headers=ingestion_only_h,
                json={"reason": "Ingestion key cannot approve"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                f"/api/v1/remediations/{rem_id}/reject",
                json={"reason": "Missing auth reject"},
            ).status_code
            == 401
        )

        # 2. Unauthenticated execution / rollback / cancel rejected
        assert client.post(f"/api/v1/remediations/{rem_id}/execute", json={}).status_code == 401
        assert client.post(f"/api/v1/remediations/{rem_id}/rollback", json={"reason": "No auth"}).status_code == 401
        assert client.post(f"/api/v1/remediations/{rem_id}/cancel", json={"reason": "No auth"}).status_code == 401

        # 3 & 5. Normal authenticated user (viewer) & planner & executor CANNOT approve; X-Actor-Role ignored
        for bad_hdr in (
            viewer_h,
            {**viewer_h, "X-Actor-Role": "approver"},
            {**viewer_h, "X-Actor-Role": "sre-approver"},
            {**viewer_h, "X-Actor-Role": "admin"},
            planner_h,
            {**executor_h, "X-Actor-Role": "approver"},
        ):
            r = client.post(
                f"/api/v1/remediations/{rem_id}/approve",
                headers=bad_hdr,
                json={"reviewed_by": "fake:admin", "reviewer_role": "sre-approver", "reason": "Try approve"},
            )
            assert r.status_code == 403
            r_rej = client.post(
                f"/api/v1/remediations/{rem_id}/reject",
                headers=bad_hdr,
                json={"reason": "Try reject"},
            )
            assert r_rej.status_code == 403

        # 4 & 5. Normal authenticated user (viewer) CANNOT execute/rollback/cancel even with X-Actor-Role
        for bad_exec_hdr in (
            viewer_h,
            {**viewer_h, "X-Actor-Role": "executor"},
            {**viewer_h, "X-Actor-Role": "sre-operator"},
            {**viewer_h, "X-Actor-Role": "admin"},
            planner_h,
            {**approver_h, "X-Actor-Role": "executor"},
        ):
            r_ex = client.post(
                f"/api/v1/remediations/{rem_id}/execute",
                headers=bad_exec_hdr,
                json={"executed_by": "fake:executor"},
            )
            assert r_ex.status_code == 403
            r_rb = client.post(
                f"/api/v1/remediations/{rem_id}/rollback",
                headers=bad_exec_hdr,
                json={"reason": "Try rollback"},
            )
            assert r_rb.status_code == 403

        # 6 & 8. Authorized approver approves & server records verified identity (ignores spoofed body identity/role)
        ok_app = client.post(
            f"/api/v1/remediations/{rem_id}/approve",
            headers={**approver_h, "X-Actor-Role": "viewer"},
            json={
                "reviewed_by": "spoofed-director",
                "reviewer_role": "super-admin",
                "reason": "Validated scale-out v1",
            },
        )
        assert ok_app.status_code == 200
        app_body = ok_app.json()
        assert app_body["decision"] == "APPROVED"
        assert app_body["reviewed_by"] == "user:approver-alice"
        assert app_body["metadata"]["authenticated_actor"] == "user:approver-alice"
        assert app_body["metadata"]["authenticated_role"] == "approver"
        assert app_body["metadata"]["reviewer_role"] == "approver"

        # 9. Modifying plan invalidates prior approval and blocks execution until re-approved
        mod = client.patch(
            f"/api/v1/remediations/{rem_id}/plan",
            headers=planner_h,
            json={"action_parameters": {"replicas": 6}, "actor": "spoofed-mod", "reason": "Need 6 replicas"},
        )
        assert mod.status_code == 200 and mod.json()["plan_version"] == 2 and mod.json()["plan_status"] == "DRAFT"
        assert client.post(f"/api/v1/remediations/{rem_id}/execute", headers=executor_h, json={}).status_code == 403

        # Request & approve v2 using signed bearer approver token; execute via separate executor role
        assert (
            client.post(f"/api/v1/remediations/{rem_id}/request-approval", headers=planner_h, json={}).status_code
            == 200
        )
        # Approver still CANNOT execute their own approval!
        assert (
            client.post(f"/api/v1/remediations/{rem_id}/execute", headers=signed_approver_h, json={}).status_code == 403
        )

        ok_app2 = client.post(
            f"/api/v1/remediations/{rem_id}/approve",
            headers=signed_approver_h,
            json={"reason": "Approved v2 via signed token"},
        )
        assert ok_app2.status_code == 200 and ok_app2.json()["reviewed_by"] == "user:lead-signed"

        # 7 & 8. Authorized executor executes approved v2 and identity is server-attributed
        ok_exec = client.post(
            f"/api/v1/remediations/{rem_id}/execute",
            headers=executor_h,
            json={"executed_by": "spoofed-someone", "idempotency_key": "sec-exec-v2"},
        )
        assert ok_exec.status_code == 200
        assert ok_exec.json()["status"] == "EXECUTED"
        assert ok_exec.json()["executed_by"] == "user:executor-carol"

        # Rollback via authorized executor & verify complete server-attributed audit trail
        ok_rb = client.post(
            f"/api/v1/remediations/{rem_id}/rollback",
            headers=executor_h,
            json={"triggered_by": "spoofed-rb", "reason": "Post-change rollback check"},
        )
        assert ok_rb.status_code == 200 and ok_rb.json()["triggered_by"] == "user:executor-carol"

        audit_events = client.get(f"/api/v1/remediations/{rem_id}/audit", headers=viewer_h).json()
        by_type = {ev["event_type"]: ev for ev in audit_events}
        assert by_type["PLAN_CREATED"]["actor"] == "user:planner-sam"
        assert by_type["APPROVAL_REQUESTED"]["actor"] == "user:planner-sam"
        assert by_type["PLAN_MODIFIED"]["actor"] == "user:planner-sam"
        assert by_type["APPROVAL_REVOKED"]["actor"] == "user:planner-sam"
        assert by_type["APPROVAL_DECIDED"]["actor"] == "user:lead-signed"
        assert by_type["APPROVAL_DECIDED"]["metadata"]["authenticated_role"] == "approver"
        assert by_type["EXECUTION_COMPLETED"]["actor"] == "user:executor-carol"
        assert by_type["EXECUTION_COMPLETED"]["metadata"]["authenticated_role"] == "executor"
        assert by_type["ROLLBACK_COMPLETED"]["actor"] == "user:executor-carol"
        assert by_type["ROLLBACK_COMPLETED"]["metadata"]["authenticated_role"] == "executor"
