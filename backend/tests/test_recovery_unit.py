"""Unit & API tests covering Phase 07 mandatory recovery, SLO, resilience, and RBAC scenarios."""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.incidents.schemas.incident import TransitionRequest
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from app.recovery.models import RecoveryDecisionRecord
from app.recovery.schemas import (
    BaselineCaptureInput,
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    RetryVerificationInput,
    ServiceHealthSnapshot,
    SLOPolicyConfig,
    VerificationWindowConfig,
)
from app.recovery.service import InvalidExecutionReferenceError, RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import RemediationService
from app.telemetry.schemas.envelope import TelemetryEnvelope
from fastapi.testclient import TestClient
from sqlalchemy import select

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.scenarios.recovery_scenarios import build_synthetic_recovery_scenarios  # noqa: E402


def _sqlite_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "phase07_unit.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
        nats_enabled=False,
        ollama_base_url="http://127.0.0.1:19999",  # Intentionally unreachable Ollama
        ingestion_api_key="phase07-key",
        require_ingestion_auth=True,
        remediation_auth_tokens={
            "tok-viewer": {"actor_id": "user:viewer-1", "role": "viewer"},
            "tok-approver": {"actor_id": "user:approver-alice", "role": "approver"},
            "tok-executor": {"actor_id": "user:executor-bob", "role": "executor"},
        },
    )


def _seed_executed_remediation(
    inc_svc: IncidentService,
    inv_svc: InvestigationService,
    rem_svc: RemediationService,
    *,
    tag: str,
    service: str = "checkout-service",
    offset_hours: int = 0,
) -> tuple[str, str, str]:
    t0 = datetime(2026, 12, 13, 15, 0, 0, tzinfo=UTC) + timedelta(hours=offset_hours)
    sig = DetectionSignal(
        signal_id=f"r-sig-{tag}",
        event_id=f"r-evt-{tag}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0,
        service_name=service,
        host="node-1",
        resource_id=service,
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=94.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=14.0,
        confidence=0.90,
        evidence_ids=[f"r-evt-{tag}"],
        source_dataset="unit_recovery",
        source_type="metric",
        explanation=f"{service} saturated; restart_service",
    )
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"r-cand-{tag}",
        first_seen=t0,
        last_seen=t0,
        affected_services=[service],
        affected_resources=[service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.90,
    )
    inc_id = inc_svc.process_candidate(cand, actor="unit-detector").incident_id
    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    inv_svc.execute_investigation_sync(inv.id)
    plan = rem_svc.create_plan_from_investigation(
        FromInvestigationRequest(investigation_id=inv.id, proposed_action="restart_service")
    )
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="op:unit"))
    rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:unit", reason="Approved for verification"))
    exec_res = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="exec:unit"))
    return inc_id, plan.id, exec_res.id


def test_all_10_synthetic_recovery_scenarios_and_lifecycle(tmp_path: Path) -> None:
    """Scenarios 1, 3-10, 12-16, 20: verify SRE-R01..R10, idempotency, lifecycle, recurrence & immutability."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)
    rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

    t0 = datetime(2026, 12, 13, 15, 0, 0, tzinfo=UTC)
    scenarios = build_synthetic_recovery_scenarios()
    assert len(scenarios) == 10

    first_exec_id: str | None = None
    first_inc_id: str | None = None
    for idx, sc in enumerate(scenarios):
        inc_id, rem_id, exec_id = _seed_executed_remediation(
            inc_svc,
            inv_svc,
            rem_svc,
            tag=sc.scenario_id,
            service=sc.affected_services[0],
            offset_hours=idx * 2,
        )
        baseline_id: str | None = None
        if sc.create_invalid_baseline:
            bl = rec_svc.capture_baseline(
                BaselineCaptureInput(
                    incident_id=inc_id,
                    service_name=sc.baseline_service,
                    metric_name="cpu_utilization",
                    values=[20.0, 21.0, 22.0],
                    window_start=t0 - timedelta(minutes=15),
                    window_end=t0 - timedelta(minutes=5),
                )
            )
            baseline_id = bl.id

        res = rec_svc.verify_recovery(
            RecoveryVerificationCreate(
                incident_id=inc_id,
                remediation_id=rem_id,
                execution_id=exec_id,
                baseline_id=baseline_id,
                affected_services=sc.affected_services,
                window_config=sc.window_config,
                telemetry=sc.telemetry,
                created_by="verifier:unit",
            )
        )
        assert res.status == sc.expected_status, f"{sc.scenario_id} got {res.status}: {res.decision_reason}"
        inc_detail = inc_svc.get_incident_detail(inc_id)
        if sc.expected_incident_resolved:
            assert inc_detail.status == "RESOLVED"
        else:
            assert inc_detail.status != "RESOLVED"

        if sc.scenario_id == "SRE-R01":
            first_exec_id = exec_id
            first_inc_id = inc_id

    # Scenario 16: Duplicate verification request is idempotent
    assert first_exec_id and first_inc_id
    dup = rec_svc.verify_recovery(RecoveryVerificationCreate(incident_id=first_inc_id, execution_id=first_exec_id))
    assert dup.status == "RECOVERED" and rec_svc.stats.idempotent_hits >= 1

    # Scenario 15: Recurrence after recovery reopens resolved incident
    recur_sig = DetectionSignal(
        signal_id="r-sig-recur-1",
        event_id="evt-recur-1",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0 + timedelta(minutes=10),
        service_name="checkout-service",
        host="node-1",
        resource_id="checkout-service",
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=95.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=15.0,
        confidence=0.92,
        evidence_ids=["evt-recur-1"],
        source_dataset="unit_recovery",
        source_type="metric",
        explanation="checkout-service CPU recurred after recovery",
    )
    reopen_cand = CorrelatedIncidentCandidate(
        candidate_id="r-cand-recur-1",
        first_seen=t0 + timedelta(minutes=10),
        last_seen=t0 + timedelta(minutes=10),
        affected_services=["checkout-service"],
        affected_resources=["checkout-service"],
        detection_signals=[recur_sig],
        related_event_ids=["evt-recur-1"],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.92,
    )
    recur_res = inc_svc.process_candidate(reopen_cand, actor="unit-detector")
    assert recur_res.incident_id == first_inc_id and recur_res.status == "REOPENED"

    # Append-only guard on RecoveryDecisionRecord
    with pytest.raises(ValueError, match="append-only"), transaction_scope(inc_svc.session_factory) as s:
        dec = s.scalars(select(RecoveryDecisionRecord)).first()
        assert dec is not None
        dec.decision_reason = "Tampered"
        s.flush()


def test_verification_failures_slo_insufficient_samples_and_isolation(tmp_path: Path) -> None:
    """Scenarios 2, 3, 4, 9, 11, 12, 14, 20: bad execution, infra error, single HTTP insufficient, SLOs."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)
    rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

    inc_id, rem_id, exec_id = _seed_executed_remediation(inc_svc, inv_svc, rem_svc, tag="edge")

    # Scenario 2: Invalid execution reference rejected
    with pytest.raises(InvalidExecutionReferenceError):
        rec_svc.verify_recovery(RecoveryVerificationCreate(incident_id=inc_id, execution_id="nonexistent-exec-id"))

    # Scenario 9: Verification infrastructure failure produces VERIFICATION_FAILED & keeps incident unresolved
    infra_fail = rec_svc.verify_recovery(
        RecoveryVerificationCreate(
            incident_id=inc_id,
            remediation_id=rem_id,
            execution_id=exec_id,
            idempotency_key="v-infra-fail",
            telemetry=RecoveryTelemetryBundle(simulate_infra_error="Prometheus query connection refused"),
        )
    )
    assert infra_fail.status == "VERIFICATION_FAILED"
    assert inc_svc.get_incident_detail(inc_id).status != "RESOLVED"

    # Retry pass appends a second decision record without overwriting first
    retried = rec_svc.retry_verification(
        infra_fail.id,
        RetryVerificationInput(
            telemetry=RecoveryTelemetryBundle(
                service_health=[
                    ServiceHealthSnapshot(service_name="checkout-service", http_ok=True, readiness_ok=False)
                ],
                envelopes=[],
            ),
            reason="Retry after Prometheus restored",
        ),
    )
    assert retried.status == "NOT_RECOVERED" and len(retried.decisions) == 2

    # Scenario 11 & 12: Insufficient samples prevents recovery claim even with passing SLO/health
    t0 = datetime(2026, 12, 13, 15, 30, 0, tzinfo=UTC)
    one_sample = [
        TelemetryEnvelope(
            event_id="slo-one-1",
            event_type="metric",
            occurred_at=t0,
            ingested_at=t0,
            source="unit",
            correlation_id="c1",
            payload={"metric_name": "api_latency_ms", "metric_value": 45.0, "service_name": "checkout-service"},
        )
    ]
    insuff = rec_svc.verify_recovery(
        RecoveryVerificationCreate(
            incident_id=inc_id,
            remediation_id=rem_id,
            idempotency_key="v-insuff-1",
            window_config=VerificationWindowConfig(min_samples=3, min_sustained_seconds=0.0),
            slo_config=SLOPolicyConfig(min_samples=3, p95_latency_ms=100.0),
            telemetry=RecoveryTelemetryBundle(
                service_health=[ServiceHealthSnapshot(service_name="checkout-service")],
                envelopes=one_sample,
            ),
        )
    )
    assert insuff.status == "INCONCLUSIVE"
    assert any(o.source_type == "slo" and o.status == "INSUFFICIENT" for o in insuff.observations)

    # Lifecycle check: unresolved incident can transition to INVESTIGATING cleanly (lifecycle preserved)
    inc_svc.transition_incident(
        inc_id,
        target_status="INVESTIGATING",
        req=TransitionRequest(actor="sre:unit", reason="Post-failed recovery triage"),
    )


def test_recovery_rest_api_rbac_no_spoof_and_graceful_shutdown(tmp_path: Path) -> None:
    """Scenario 21 + REST API routes + RBAC separation + no direct RECOVERED override."""
    settings = _sqlite_settings(tmp_path)
    app = create_app(settings)
    inc_svc: IncidentService = app.state.incident_service
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc: RemediationService = app.state.remediation_service

    viewer_h = {"Authorization": "Bearer tok-viewer"}
    approver_h = {"Authorization": "Bearer tok-approver"}
    executor_h = {"Authorization": "Bearer tok-executor"}

    with TestClient(app) as client:
        inc_svc.initialize_schema_and_seed()
        inc_id, rem_id, exec_id = _seed_executed_remediation(inc_svc, inv_svc, rem_svc, tag="api7")

        # Unauthenticated rejected
        assert client.get("/api/v1/recovery/statistics").status_code == 401
        assert client.post("/api/v1/recovery/", json={"incident_id": inc_id}).status_code == 401

        # Viewer & Approver cannot trigger recovery verification or cancel (even with spoofed X-Actor-Role)
        assert (
            client.post(
                "/api/v1/recovery/",
                headers={**viewer_h, "X-Actor-Role": "executor"},
                json={"incident_id": inc_id},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/recovery/",
                headers={**approver_h, "X-Actor-Role": "executor"},
                json={"incident_id": inc_id},
            ).status_code
            == 403
        )

        # Executor triggers verification without healthy telemetry -> INCONCLUSIVE (cannot spoof RECOVERED)
        t0 = datetime(2026, 12, 13, 16, 0, 0, tzinfo=UTC)
        created = client.post(
            "/api/v1/recovery/",
            headers=executor_h,
            json={
                "incident_id": inc_id,
                "remediation_id": rem_id,
                "execution_id": exec_id,
                "created_by": "spoofed-creator",
                "telemetry": {"telemetry_healthy": False, "service_health": [], "envelopes": []},
            },
        )
        assert created.status_code == 201
        body = created.json()
        assert body["status"] == "INCONCLUSIVE"
        assert body["created_by"] == "user:executor-bob"
        vid = body["id"]

        # Read endpoints cleanly accessible to authenticated viewer
        assert client.get(f"/api/v1/recovery/{vid}", headers=viewer_h).status_code == 200
        assert client.get(f"/api/v1/recovery/{vid}/observations", headers=viewer_h).status_code == 200
        assert len(client.get(f"/api/v1/recovery/{vid}/decision", headers=viewer_h).json()) == 1
        assert len(client.get(f"/api/v1/recovery/{vid}/timeline", headers=viewer_h).json()) >= 1
        assert client.get(f"/api/v1/recovery/incidents/{inc_id}/status", headers=viewer_h).status_code == 200
        assert client.get("/api/v1/recovery/services/checkout-service/health", headers=viewer_h).status_code == 200
        assert client.get("/api/v1/recovery/slos", headers=viewer_h).json()["availability_target"] == 0.99
        assert client.get("/api/v1/recovery/health", headers=viewer_h).json()["ollama_dependency"] == "NOT_REQUIRED"

        # Cancel flow protected against viewer, allowed for executor
        assert client.post(f"/api/v1/recovery/{vid}/cancel", headers=viewer_h, json={"reason": "No"}).status_code == 403
        can = client.post(
            f"/api/v1/recovery/{vid}/cancel",
            headers=executor_h,
            json={"reason": "Superseded by manual rollback"},
        )
        assert can.status_code == 200 and can.json()["status"] == "CANCELLED"
        assert "sentinelops_recovery_verifications_total" in client.get("/metrics").text
        # Capture baseline via POST /baselines
        bl_resp = client.post(
            "/api/v1/recovery/baselines",
            headers=executor_h,
            json={
                "incident_id": inc_id,
                "service_name": "checkout-service",
                "metric_name": "cpu_utilization",
                "values": [24.0, 25.0, 26.0],
                "window_start": (t0 - timedelta(minutes=10)).isoformat(),
                "window_end": t0.isoformat(),
            },
        )
        assert bl_resp.status_code == 201 and bl_resp.json()["quality_status"] == "VALID"
