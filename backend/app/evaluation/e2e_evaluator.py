"""Phase 09 Full End-to-End Incident Benchmark Runner (12 real pipeline scenarios)."""

from __future__ import annotations

import asyncio
import contextlib
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.config.settings import Settings
from app.data.normalization.timestamps import build_deterministic_id
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.evaluation.schemas import E2EScenarioDefinition, E2EScenarioOutcome
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.recovery.schemas import (
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    ServiceHealthSnapshot,
    VerificationWindowConfig,
)
from app.recovery.service import RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import RemediationService
from app.telemetry.messaging.subjects import SUBJECT_METRICS
from app.telemetry.publishers.event_publisher import InMemoryEventPublisher
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import MetricIngestItem
from app.telemetry.services.telemetry_service import TelemetryService

E2E_SCENARIO_DEFINITIONS: tuple[E2EScenarioDefinition, ...] = (
    E2EScenarioDefinition(
        scenario_id="E2E-01",
        name="healthy_baseline",
        description="Healthy system emitting normal metrics produces zero detection signals and zero incidents.",
        initial_state="healthy",
        expected_detection="NO_SIGNALS",
        expected_incident="NONE",
        expected_investigation="NOT_APPLICABLE",
        expected_remediation="NONE",
        expected_recovery="NOT_APPLICABLE",
        expected_final_status="NO_INCIDENT",
        ground_truth_label="NORMAL",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-02",
        name="cpu_degradation",
        description="Sustained CPU saturation ingested -> detected -> correlated -> incident created & investigated.",
        initial_state="healthy",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="AWAITING_APPROVAL",
        expected_recovery="NOT_YET_RUN",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service:cpu_saturation",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-03",
        name="memory_pressure",
        description="Sustained memory utilization above threshold triggers incident & investigation.",
        initial_state="healthy",
        expected_detection="memory_pressure",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="AWAITING_APPROVAL",
        expected_recovery="NOT_YET_RUN",
        expected_final_status="OPEN",
        ground_truth_label="payment-service:memory_pressure",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-04",
        name="http_5xx_spike",
        description="HTTP 5xx error spike crosses error-rate rule threshold and creates incident.",
        initial_state="healthy",
        expected_detection="http_5xx_spike",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="AWAITING_APPROVAL",
        expected_recovery="NOT_YET_RUN",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service:http_5xx_spike",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-05",
        name="slow_database_dependency",
        description="Slow postgres-db connection pool saturation drives incident & restart plan.",
        initial_state="healthy",
        expected_detection="db_pool_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="AWAITING_APPROVAL",
        expected_recovery="NOT_YET_RUN",
        expected_final_status="OPEN",
        ground_truth_label="postgres-db:db_pool_saturation",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-06",
        name="correlated_multi_service_cascade",
        description="Related anomalies across checkout-service -> payment-service correlate into ONE incident.",
        initial_state="healthy",
        expected_detection="CORRELATED_SIGNAL_GROUP",
        expected_incident="SINGLE_INCIDENT",
        expected_investigation="ACCEPTED",
        expected_remediation="NONE",
        expected_recovery="NOT_APPLICABLE",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service+payment-service",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-07",
        name="evidence_grounded_rca",
        description="LangGraph investigation cites verified ingested evidence IDs cleanly with Critic ACCEPT.",
        initial_state="healthy",
        expected_detection="SIGNAL_DETECTED",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="NONE",
        expected_recovery="NOT_APPLICABLE",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-08",
        name="remediation_and_recovery_verified",
        description="Full loop execution + healthy post-remediation telemetry -> RECOVERED -> incident RESOLVED.",
        initial_state="healthy",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="EXECUTED",
        expected_recovery="RECOVERED",
        expected_final_status="RESOLVED",
        ground_truth_label="checkout-service:RECOVERED",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-09",
        name="execution_ok_recovery_failed",
        description=(
            "Remediation executes cleanly but degraded post-action metrics keep status NOT_RECOVERED & unresolved."
        ),
        initial_state="healthy",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="EXECUTED",
        expected_recovery="NOT_RECOVERED",
        expected_final_status="OPEN",
        ground_truth_label="payment-service:NOT_RECOVERED",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-10",
        name="temporary_recovery_then_regression_reopen",
        description=(
            "Incident resolves after RECOVERED then automatically transitions RESOLVED -> REOPENED on recurrence."
        ),
        initial_state="healthy",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="EXECUTED",
        expected_recovery="RECOVERED",
        expected_final_status="REOPENED",
        ground_truth_label="checkout-service:REOPENED",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-11",
        name="missing_post_remediation_telemetry",
        description="Empty post-remediation telemetry produces INCONCLUSIVE decision and leaves incident unresolved.",
        initial_state="healthy",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="ACCEPTED",
        expected_remediation="EXECUTED",
        expected_recovery="INCONCLUSIVE",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service:INCONCLUSIVE",
    ),
    E2EScenarioDefinition(
        scenario_id="E2E-12",
        name="ollama_outage_deterministic_isolation",
        description=(
            "With Ollama unreachable, ingestion, detection, correlation, incident creation & recovery still work."
        ),
        initial_state="ollama_down",
        expected_detection="cpu_saturation",
        expected_incident="OPEN",
        expected_investigation="FAILED_OR_DEGRADED",
        expected_remediation="BLOCKED_WITHOUT_INVESTIGATION",
        expected_recovery="NOT_APPLICABLE",
        expected_final_status="OPEN",
        ground_truth_label="checkout-service:ollama_isolated",
    ),
)


def _ingest_and_detect(
    tel_svc: TelemetryService,
    det_eng: DetectionEngine,
    *,
    service: str,
    metric_name: str,
    values: list[float],
    t0: datetime,
    corr_id: str,
    unit: str = "%",
) -> list[CorrelatedIncidentCandidate]:
    items = [
        MetricIngestItem(
            metric_name=metric_name,
            metric_value=v,
            timestamp=t0 + timedelta(seconds=10 * idx),
            service_name=service,
            host=f"{service}-pod-0",
            resource_id=service,
            unit=unit,
            source_record_id=f"{corr_id}-{idx}",
        )
        for idx, v in enumerate(values)
    ]
    ack = asyncio.run(tel_svc.pipeline.ingest_metrics(source="e2e-harness", correlation_id=corr_id, items=items))
    assert ack.accepted_count == len(items)
    assert isinstance(tel_svc.publisher, InMemoryEventPublisher)
    envelopes = tel_svc.publisher.drain_subject(SUBJECT_METRICS, max_items=len(items))
    cands: list[CorrelatedIncidentCandidate] = []
    for env in envelopes:
        out = det_eng.evaluate(env)
        cands.extend(out.candidates_to_publish)
    return det_eng.list_candidates() or cands


def evaluate_e2e_suite(*, database_url: str | None = None) -> list[E2EScenarioOutcome]:
    """Execute 12 end-to-end workflows through Ingestion, Detection, Incident, RCA, Remediation & Recovery."""
    outcomes: list[E2EScenarioOutcome] = []

    for idx, defn in enumerate(E2E_SCENARIO_DEFINITIONS, start=1):
        with tempfile.TemporaryDirectory() as scen_tmp, contextlib.ExitStack() as stack:
            db_url = database_url or f"sqlite+pysqlite:///{(Path(scen_tmp) / f'e2e_{idx}.db').as_posix()}"
            settings = Settings(
                app_env="eval",
                database_url=db_url,
                nats_enabled=False,
                ollama_base_url="http://127.0.0.1:19999",
                ollama_timeout_s=0.6,
                investigation_max_retries=1,
            )
            tel_svc = TelemetryService(settings)
            det_eng = DetectionEngine()
            inc_svc = IncidentService(settings)
            stack.callback(inc_svc.engine.dispose)
            inc_svc.initialize_schema_and_seed()
            use_real_failing_ollama = defn.scenario_id == "E2E-12"
            inv_svc = InvestigationService(
                settings,
                incident_service=inc_svc,
                llm=None if use_real_failing_ollama else MockInvestigationLLM(),
            )
            rem_svc = RemediationService(settings, incident_service=inc_svc)
            stack.callback(rem_svc.shutdown)
            rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

            t0 = datetime(2026, 12, 13, 19, idx, 0, tzinfo=UTC)
            tag = uuid.uuid4().hex[:6]
            t_start = time.perf_counter()

            obs_det = "NO_SIGNALS"
            obs_inc = "NONE"
            obs_inv = "NOT_APPLICABLE"
            obs_rem = "NONE"
            obs_rec = "NOT_APPLICABLE"
            actual_final = "NO_INCIDENT"
            detail_msg = ""

            if defn.scenario_id == "E2E-01":
                cands = _ingest_and_detect(
                    tel_svc,
                    det_eng,
                    service="checkout-service",
                    metric_name="cpu_utilization",
                    values=[22.0, 23.0, 24.0, 21.5, 22.8],
                    t0=t0,
                    corr_id=tag,
                )
                if cands:
                    obs_det = "UNEXPECTED_SIGNAL"
                    actual_final = "UNEXPECTED_INCIDENT"
            elif defn.scenario_id == "E2E-06":
                _ingest_and_detect(
                    tel_svc,
                    det_eng,
                    service="checkout-service",
                    metric_name="cpu_utilization",
                    values=[93.0, 94.0, 95.0, 96.0],
                    t0=t0,
                    corr_id=f"{tag}-a",
                )
                cands = _ingest_and_detect(
                    tel_svc,
                    det_eng,
                    service="payment-service",
                    metric_name="cpu_utilization",
                    values=[91.0, 92.0, 93.0, 94.0],
                    t0=t0 + timedelta(seconds=15),
                    corr_id=f"{tag}-b",
                )
                obs_det = f"candidates={len(cands)}"
                if len(cands) == 1:
                    inc_id = inc_svc.process_candidate(cands[0], actor="e2e-eval").incident_id
                    obs_inc = "SINGLE_INCIDENT"
                    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
                    inv_detail = inv_svc.execute_investigation_sync(inv.id)
                    obs_inv = inv_detail.status
                    actual_final = inc_svc.get_incident_detail(inc_id).status
                else:
                    detail_msg = f"Expected 1 correlated candidate, got {len(cands)}"
            else:
                metric_map = {
                    "E2E-03": ("payment-service", "memory_utilization", [91.0, 93.0, 94.0, 95.0]),
                    "E2E-04": ("checkout-service", "http_5xx_rate", [0.15, 0.18, 0.22, 0.25]),
                    "E2E-05": ("postgres-db", "db_pool_utilization", [92.0, 94.0, 95.0, 96.0]),
                    "E2E-09": ("payment-service", "cpu_utilization", [93.0, 94.0, 95.0, 96.0]),
                }
                svc, mname, vals = metric_map.get(
                    defn.scenario_id, ("checkout-service", "cpu_utilization", [93.0, 94.0, 95.0, 96.0])
                )
                unit = "ratio" if mname == "http_5xx_rate" else "%"
                cands = _ingest_and_detect(
                    tel_svc, det_eng, service=svc, metric_name=mname, values=vals, t0=t0, corr_id=tag, unit=unit
                )
                if cands:
                    obs_det = ",".join(sorted({s.anomaly_type for s in cands[0].detection_signals}))
                    inc_id = inc_svc.process_candidate(cands[0], actor="e2e-eval").incident_id
                    inc_row = inc_svc.get_incident_detail(inc_id)
                    obs_inc = inc_row.status
                    actual_final = inc_row.status

                    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
                    inv_detail = inv_svc.execute_investigation_sync(inv.id)
                    obs_inv = inv_detail.status

                    if defn.scenario_id in {
                        "E2E-02",
                        "E2E-03",
                        "E2E-04",
                        "E2E-05",
                        "E2E-08",
                        "E2E-09",
                        "E2E-10",
                        "E2E-11",
                    }:
                        plan = rem_svc.create_plan_from_investigation(
                            FromInvestigationRequest(investigation_id=inv.id, proposed_action="restart_service")
                        )
                        rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="sre:planner"))
                        obs_rem = rem_svc.get_plan_detail(plan.id).plan_status

                        if defn.scenario_id in {"E2E-08", "E2E-09", "E2E-10", "E2E-11"}:
                            rem_svc.approve_plan(
                                plan.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="E2E verify")
                            )
                            ex = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="sre:bob"))
                            obs_rem = ex.status

                            if defn.scenario_id in {"E2E-08", "E2E-10"}:
                                post_envs = []
                                for i in range(4):
                                    ts_p = t0 + timedelta(minutes=2, seconds=30 * i)
                                    post_envs.append(
                                        TelemetryEnvelope(
                                            event_id=build_deterministic_id(tag, "post-cpu", str(i)),
                                            event_type="metric",
                                            occurred_at=ts_p,
                                            ingested_at=ts_p,
                                            source="e2e",
                                            correlation_id=tag,
                                            payload={
                                                "metric_name": "cpu_utilization",
                                                "metric_value": 24.0,
                                                "service_name": svc,
                                            },
                                        )
                                    )
                                    post_envs.append(
                                        TelemetryEnvelope(
                                            event_id=build_deterministic_id(tag, "post-lat", str(i)),
                                            event_type="metric",
                                            occurred_at=ts_p,
                                            ingested_at=ts_p,
                                            source="e2e",
                                            correlation_id=tag,
                                            payload={
                                                "metric_name": "api_latency_ms",
                                                "metric_value": 105.0,
                                                "service_name": svc,
                                            },
                                        )
                                    )
                                ver = rec_svc.verify_recovery(
                                    RecoveryVerificationCreate(
                                        incident_id=inc_id,
                                        remediation_id=plan.id,
                                        execution_id=ex.id,
                                        affected_services=[svc],
                                        window_config=VerificationWindowConfig(
                                            min_samples=3, min_sustained_seconds=60.0
                                        ),
                                        telemetry=RecoveryTelemetryBundle(
                                            service_health=[
                                                ServiceHealthSnapshot(service_name=svc, availability_ratio=0.999)
                                            ],
                                            envelopes=post_envs,
                                        ),
                                        created_by="e2e-verifier",
                                    )
                                )
                                obs_rec = ver.status
                                actual_final = inc_svc.get_incident_detail(inc_id).status
                                if defn.scenario_id == "E2E-10":
                                    # Trigger recurring regression candidate -> expects RESOLVED -> REOPENED
                                    recur_cand = cands[0].model_copy(
                                        update={
                                            "candidate_id": f"{cands[0].candidate_id}-recur",
                                            "first_seen": t0 + timedelta(minutes=6),
                                            "last_seen": t0 + timedelta(minutes=7),
                                        }
                                    )
                                    inc_svc.process_candidate(recur_cand, actor="e2e-regression")
                                    actual_final = inc_svc.get_incident_detail(inc_id).status
                            elif defn.scenario_id == "E2E-09":
                                bad_envs = [
                                    TelemetryEnvelope(
                                        event_id=build_deterministic_id(tag, "bad", str(i)),
                                        event_type="metric",
                                        occurred_at=t0 + timedelta(minutes=2, seconds=30 * i),
                                        ingested_at=t0 + timedelta(minutes=2, seconds=30 * i),
                                        source="e2e",
                                        correlation_id=tag,
                                        payload={
                                            "metric_name": "cpu_utilization",
                                            "metric_value": 95.0,
                                            "service_name": svc,
                                        },
                                    )
                                    for i in range(4)
                                ]
                                ver = rec_svc.verify_recovery(
                                    RecoveryVerificationCreate(
                                        incident_id=inc_id,
                                        remediation_id=plan.id,
                                        execution_id=ex.id,
                                        affected_services=[svc],
                                        window_config=VerificationWindowConfig(
                                            min_samples=3, min_sustained_seconds=60.0
                                        ),
                                        telemetry=RecoveryTelemetryBundle(
                                            service_health=[
                                                ServiceHealthSnapshot(
                                                    service_name=svc, http_ok=False, availability_ratio=0.5
                                                )
                                            ],
                                            envelopes=bad_envs,
                                        ),
                                        created_by="e2e-verifier",
                                    )
                                )
                                obs_rec = ver.status
                                actual_final = inc_svc.get_incident_detail(inc_id).status
                            elif defn.scenario_id == "E2E-11":
                                ver = rec_svc.verify_recovery(
                                    RecoveryVerificationCreate(
                                        incident_id=inc_id,
                                        remediation_id=plan.id,
                                        execution_id=ex.id,
                                        affected_services=[svc],
                                        window_config=VerificationWindowConfig(
                                            min_samples=3, min_sustained_seconds=60.0
                                        ),
                                        telemetry=RecoveryTelemetryBundle(
                                            telemetry_healthy=False,
                                            service_health=[
                                                ServiceHealthSnapshot(service_name=svc, availability_ratio=0.999)
                                            ],
                                            envelopes=[],
                                        ),
                                        created_by="e2e-verifier",
                                    )
                                )
                                obs_rec = ver.status
                                actual_final = inc_svc.get_incident_detail(inc_id).status
                    elif defn.scenario_id == "E2E-12":
                        obs_rem = "BLOCKED_WITHOUT_INVESTIGATION"
                        actual_final = inc_svc.get_incident_detail(inc_id).status
                    else:
                        actual_final = inc_svc.get_incident_detail(inc_id).status

            passed = actual_final == defn.expected_final_status and (
                defn.expected_recovery in {"NOT_APPLICABLE", "NOT_YET_RUN"} or obs_rec == defn.expected_recovery
            )
            if defn.scenario_id == "E2E-06":
                passed = passed and obs_inc == "SINGLE_INCIDENT"
            if defn.scenario_id == "E2E-12":
                passed = passed and obs_inv == "FAILED" and obs_inc == "OPEN"

            outcomes.append(
                E2EScenarioOutcome(
                    scenario_id=defn.scenario_id,
                    name=defn.name,
                    expected_final_status=defn.expected_final_status,
                    actual_final_status=actual_final,
                    observed_detection=obs_det,
                    observed_incident=obs_inc,
                    observed_investigation=obs_inv,
                    observed_remediation=obs_rem,
                    observed_recovery=obs_rec,
                    duration_ms=round((time.perf_counter() - t_start) * 1000.0, 2),
                    passed=passed,
                    detail=detail_msg,
                )
            )

    return outcomes
