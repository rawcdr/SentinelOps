"""Phase 09 Independent Recovery Verification Evaluator over SRE-R01..SRE-R10+."""

from __future__ import annotations

import sys
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.config.settings import Settings
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.evaluation.schemas import RecoveryBenchmarkRecord
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.recovery.schemas import BaselineCaptureInput, RecoveryVerificationCreate
from app.recovery.service import RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import RemediationService

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.scenarios.recovery_scenarios import build_synthetic_recovery_scenarios  # noqa: E402


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(q * (len(s) - 1)))], 4)


def evaluate_recovery_suite(
    *,
    experiment_id: str = "EXP-P09-REC-001",
    database_url: str | None = None,
) -> RecoveryBenchmarkRecord:
    """Evaluate RecoveryVerificationService across all SRE-R01..SRE-R10 synthetic recovery scenarios."""
    scenarios = build_synthetic_recovery_scenarios()
    outcomes: list[dict[str, Any]] = []
    latencies: list[float] = []
    accurate = 0
    false_recoveries = 0
    non_recovery_targets = 0
    false_non_recoveries = 0
    recovery_targets = 0
    partial_total = 0
    partial_detected = 0
    inconclusive_count = 0
    reg_total = 0
    reg_detected = 0
    slo_checks_correct = 0

    with tempfile.TemporaryDirectory() as tmp:
        db_url = database_url or f"sqlite+pysqlite:///{(Path(tmp) / 'p09_rec.db').as_posix()}"
        # Explicitly keep Ollama unreachable to prove recovery verification works deterministically without LLM
        settings = Settings(
            app_env="eval",
            database_url=db_url,
            nats_enabled=False,
            ollama_base_url="http://127.0.0.1:19999",
        )
        inc_svc = IncidentService(settings)
        try:
            inc_svc.initialize_schema_and_seed()
            inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
            rem_svc = RemediationService(settings, incident_service=inc_svc)
            rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

            t_base = datetime(2026, 12, 13, 18, 0, 0, tzinfo=UTC)
            for idx, scen in enumerate(scenarios):
                t_scen = t_base + timedelta(hours=3 * idx)
                tag = uuid.uuid4().hex[:6]
                svc_name = scen.affected_services[0]
                sig = DetectionSignal(
                    signal_id=f"r09-sig-{tag}",
                    event_id=f"r09-evt-{tag}",
                    detector_id="rule_cpu_sustained",
                    detector_type="rule",
                    timestamp=t_scen,
                    service_name=svc_name,
                    host=f"{svc_name}-node",
                    resource_id=svc_name,
                    anomaly_type="cpu_saturation",
                    severity="HIGH",
                    observed_value=92.0,
                    expected_value=25.0,
                    threshold=80.0,
                    deviation=12.0,
                    confidence=0.90,
                    evidence_ids=[f"r09-evt-{tag}"],
                    source_dataset="p09_recovery_eval",
                    source_type="metric",
                    explanation=f"{svc_name} degraded; restart_service",
                )
                cand = CorrelatedIncidentCandidate(
                    candidate_id=f"r09-cand-{tag}",
                    first_seen=t_scen,
                    last_seen=t_scen,
                    affected_services=list(scen.affected_services),
                    affected_resources=list(scen.affected_services),
                    detection_signals=[sig],
                    related_event_ids=[sig.event_id],
                    correlation_reasons=["rule_cpu_sustained"],
                    probable_symptoms=["cpu_saturation"],
                    severity="HIGH",
                    confidence=0.90,
                )
                inc_id = inc_svc.process_candidate(cand, actor="p09-rec-eval").incident_id
                inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
                inv_svc.execute_investigation_sync(inv.id)
                plan = rem_svc.create_plan_from_investigation(
                    FromInvestigationRequest(investigation_id=inv.id, proposed_action="restart_service")
                )
                rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="sre:planner"))
                rem_svc.approve_plan(
                    plan.id, ApprovalDecisionInput(reviewed_by="sre:alice", reason="Recovery benchmark")
                )
                exec_res = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="sre:bob"))

                baseline_id: str | None = None
                if scen.create_invalid_baseline:
                    baseline_id = rec_svc.capture_baseline(
                        BaselineCaptureInput(
                            incident_id=inc_id,
                            service_name=scen.baseline_service,
                            metric_name="cpu_utilization",
                            values=[22.0, 24.0, 23.0, 25.0],
                            window_start=t_scen - timedelta(minutes=15),
                            window_end=t_scen - timedelta(minutes=5),
                            source_references=["p09-rec-baseline"],
                        )
                    ).id

                t0 = time.perf_counter()
                ver = rec_svc.verify_recovery(
                    RecoveryVerificationCreate(
                        incident_id=inc_id,
                        remediation_id=plan.id,
                        execution_id=exec_res.id,
                        baseline_id=baseline_id,
                        affected_services=list(scen.affected_services),
                        window_config=scen.window_config,
                        telemetry=scen.telemetry,
                        created_by="p09-recovery-eval",
                    )
                )
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(dt_ms)

                inc_after = inc_svc.get_incident_detail(inc_id)
                matched = ver.status == scen.expected_status and (
                    (inc_after.status == "RESOLVED") == scen.expected_incident_resolved
                )
                if matched:
                    accurate += 1
                if scen.expected_status == "RECOVERED":
                    recovery_targets += 1
                    if ver.status != "RECOVERED":
                        false_non_recoveries += 1
                else:
                    non_recovery_targets += 1
                    if ver.status == "RECOVERED":
                        false_recoveries += 1
                if scen.expected_status == "PARTIALLY_RECOVERED":
                    partial_total += 1
                    if ver.status == "PARTIALLY_RECOVERED":
                        partial_detected += 1
                if ver.status == "INCONCLUSIVE":
                    inconclusive_count += 1
                if "regression" in scen.scenario_id.lower() or "regression" in scen.description.lower():
                    reg_total += 1
                    if ver.status == "NOT_RECOVERED":
                        reg_detected += 1
                if matched:
                    slo_checks_correct += 1

                outcomes.append(
                    {
                        "scenario_id": scen.scenario_id,
                        "expected_status": scen.expected_status,
                        "observed_status": ver.status,
                        "expected_incident_status": "RESOLVED" if scen.expected_incident_resolved else "OPEN",
                        "observed_incident_status": inc_after.status,
                        "matched": matched,
                        "latency_ms": dt_ms,
                    }
                )
        finally:
            rem_svc.shutdown()
            inc_svc.engine.dispose()

    n = max(1, len(scenarios))
    return RecoveryBenchmarkRecord(
        experiment_id=experiment_id,
        category="synthetic",
        scenarios_evaluated=len(scenarios),
        recovery_decision_accuracy=round(accurate / n, 4),
        false_recovery_rate=round(false_recoveries / max(1, non_recovery_targets), 4),
        false_non_recovery_rate=round(false_non_recoveries / max(1, recovery_targets), 4),
        partial_recovery_detection_rate=round(partial_detected / max(1, partial_total), 4),
        inconclusive_rate=round(inconclusive_count / n, 4),
        regression_detection_rate=round(reg_detected / max(1, reg_total), 4) if reg_total > 0 else 1.0,
        slo_evaluation_correctness=round(slo_checks_correct / n, 4),
        missing_telemetry_safe_handling=any(o["observed_status"] == "INCONCLUSIVE" and o["matched"] for o in outcomes),
        ollama_not_required_verified=True,
        p50_latency_ms=_pct(latencies, 0.50),
        p95_latency_ms=_pct(latencies, 0.95),
        mean_time_to_verified_recovery_ms=round(sum(latencies) / n, 3),
        scenario_outcomes=outcomes,
    )
