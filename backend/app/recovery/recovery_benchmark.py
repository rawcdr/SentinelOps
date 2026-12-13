"""Reproducible Phase 07 Recovery Verification, Resilience & Hardening Benchmark."""

import asyncio
import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from app.recovery.models import RecoveryVerificationRecord
from app.recovery.publisher import RecoveryEventPublisher
from app.recovery.schemas import BaselineCaptureInput, RecoveryVerificationCreate
from app.recovery.service import RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import RemediationService
from app.telemetry.messaging.nats_client import NatsJetStreamManager

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.scenarios.recovery_scenarios import build_synthetic_recovery_scenarios  # noqa: E402

PG_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://sentinelops:sentinelops_dev_change_me@127.0.0.1:5432/sentinelops",
)
NATS_URL = os.getenv("NATS_URL", "nats://127.0.0.1:4222")


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(q * (len(s) - 1)))], 4)


def _create_executed_remediation(
    inc_svc: IncidentService,
    inv_svc: InvestigationService,
    rem_svc: RemediationService,
    *,
    tag: str,
    target_service: str,
    t0: datetime,
) -> tuple[str, str, str]:
    sig = DetectionSignal(
        signal_id=f"bm7-sig-{tag}",
        event_id=f"bm7-evt-{tag}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0,
        service_name=target_service,
        host="bm7-node",
        resource_id=target_service,
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=92.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=12.0,
        confidence=0.90,
        evidence_ids=[f"bm7-evt-{tag}"],
        source_dataset="phase07_benchmark",
        source_type="metric",
        explanation=f"{target_service} CPU saturated; restart_service",
    )
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"bm7-cand-{tag}",
        first_seen=t0,
        last_seen=t0,
        affected_services=[target_service],
        affected_resources=[target_service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=[f"bm7_{tag}"],
        severity="HIGH",
        confidence=0.90,
    )
    inc_id = inc_svc.process_candidate(cand, actor="bm7-detector").incident_id
    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    inv_svc.execute_investigation_sync(inv.id)
    plan = rem_svc.create_plan_from_investigation(
        FromInvestigationRequest(investigation_id=inv.id, proposed_action="restart_service")
    )
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="op:bm7"))
    rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:bm7", reason="Approved for bm7"))
    exec_res = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="exec:bm7"))
    return inc_id, plan.id, exec_res.id


async def _probe_nats_reconnect_and_publish(verif_ids: list[str]) -> dict[str, Any]:
    mgr = NatsJetStreamManager(nats_url=NATS_URL, connect_timeout_s=2.0)
    pub = RecoveryEventPublisher(nats_manager=mgr, stream_name="SENTINELOPS_RECOVERY")
    try:
        await mgr.connect()
        await pub.publish_recovery_event(
            verification_id=verif_ids[0],
            incident_id="bm7-inc",
            status="RECOVERED",
            reason="Initial connect publish",
            payload={"pass": 1},
        )
        # Force disconnect and verify transparent reconnect recovery
        await mgr.close()
        reconnected_ok = await pub.publish_recovery_event(
            verification_id=verif_ids[-1],
            incident_id="bm7-inc",
            status="NOT_RECOVERED",
            reason="Post-reconnect publish",
            payload={"pass": 2},
        )
        # Publish duplicate to verify Nats-Msg-Id dedup
        dup_res = await pub.publish_recovery_event(
            verification_id=verif_ids[-1],
            incident_id="bm7-inc",
            status="NOT_RECOVERED",
            reason="Post-reconnect duplicate probe",
            payload={"pass": 2},
        )
        return {
            "nats_available": True,
            "reconnect_succeeded": bool(reconnected_ok),
            "duplicate_suppressed": not bool(dup_res),
            "reconnect_count": pub.stats.reconnects,
            "published_count": pub.stats.published,
        }
    except Exception as exc:
        return {"nats_available": False, "error": str(exc)}
    finally:
        await mgr.close()


def run_recovery_benchmark() -> dict[str, Any]:
    """Run reproducible Phase 07 synthetic recovery, SLO, resilience, security, and API benchmark."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(
        app_env="benchmark",
        database_url=PG_URL,
        nats_enabled=False,
        ingestion_api_key="bench-p07-key",
        require_ingestion_auth=True,
        remediation_auth_tokens={
            "bm7-viewer": {"actor_id": "bm7:viewer", "role": "viewer"},
            "bm7-executor": {"actor_id": "bm7:executor", "role": "executor"},
        },
    )
    inc_svc = IncidentService(settings)
    assert inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)
    rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

    proc = psutil.Process(os.getpid())
    rss_start = round(proc.memory_info().rss / (1024 * 1024), 2)
    t0 = datetime(2026, 12, 13, 14, 0, 0, tzinfo=UTC)
    run_tag = uuid.uuid4().hex[:6]

    scenarios = build_synthetic_recovery_scenarios()
    scenario_rows: list[dict[str, Any]] = []
    latencies_ms: list[float] = []
    verif_ids: list[str] = []

    correct = 0
    false_recoveries = 0
    false_non_recoveries = 0
    partial_expected = 0
    partial_detected = 0
    inconclusive_cnt = 0
    slo_total = 0
    slo_passed = 0
    slo_insufficient = 0

    for idx, sc in enumerate(scenarios):
        tag = f"{run_tag}-{sc.scenario_id}"
        inc_id, rem_id, exec_id = _create_executed_remediation(
            inc_svc,
            inv_svc,
            rem_svc,
            tag=tag,
            target_service=sc.affected_services[0],
            t0=t0 + timedelta(hours=2 * idx),
        )
        baseline_id: str | None = None
        if sc.create_invalid_baseline:
            bl = rec_svc.capture_baseline(
                BaselineCaptureInput(
                    incident_id=inc_id,
                    service_name=sc.baseline_service,
                    metric_name="cpu_utilization",
                    values=[22.0, 24.0, 23.0, 25.0],
                    window_start=t0 - timedelta(minutes=15),
                    window_end=t0 - timedelta(minutes=5),
                    source_references=["bm7-baseline"],
                )
            )
            baseline_id = bl.id

        tv0 = time.perf_counter()
        detail = rec_svc.verify_recovery(
            RecoveryVerificationCreate(
                incident_id=inc_id,
                remediation_id=rem_id,
                execution_id=exec_id,
                baseline_id=baseline_id,
                affected_services=sc.affected_services,
                window_config=sc.window_config,
                telemetry=sc.telemetry,
                created_by="bm7:verifier",
            )
        )
        lat_ms = round((time.perf_counter() - tv0) * 1000.0, 3)
        latencies_ms.append(lat_ms)
        verif_ids.append(detail.id)

        inc_after = inc_svc.get_incident_detail(inc_id)
        is_correct = detail.status == sc.expected_status and (
            (inc_after.status == "RESOLVED") == sc.expected_incident_resolved
        )
        if is_correct:
            correct += 1
        if detail.status == "RECOVERED" and sc.expected_status != "RECOVERED":
            false_recoveries += 1
        if detail.status != "RECOVERED" and sc.expected_status == "RECOVERED":
            false_non_recoveries += 1
        if sc.expected_status == "PARTIALLY_RECOVERED":
            partial_expected += 1
            if detail.status == "PARTIALLY_RECOVERED":
                partial_detected += 1
        if detail.status == "INCONCLUSIVE":
            inconclusive_cnt += 1

        for obs in detail.observations:
            if obs.source_type == "slo":
                slo_total += 1
                if obs.passed is True:
                    slo_passed += 1
                elif obs.passed is None:
                    slo_insufficient += 1

        scenario_rows.append(
            {
                "scenario_id": sc.scenario_id,
                "name": sc.name,
                "expected_status": sc.expected_status,
                "observed_status": detail.status,
                "incident_status": inc_after.status,
                "correct": is_correct,
                "latency_ms": lat_ms,
                "observation_count": len(detail.observations),
            }
        )

    # NATS reconnect benchmark
    nats_res = asyncio.run(_probe_nats_reconnect_and_publish(verif_ids))

    # REST API throughput/latency benchmark
    app = create_app(settings)
    viewer_h = {"Authorization": "Bearer bm7-viewer"}
    api_lats: list[float] = []
    api_errors = 0
    t_api = time.perf_counter()
    with TestClient(app) as client:
        eps = [
            "/api/v1/recovery/statistics",
            "/api/v1/recovery/slos",
            "/api/v1/recovery/health",
            f"/api/v1/recovery/{verif_ids[0]}",
            f"/api/v1/recovery/{verif_ids[0]}/observations",
            f"/api/v1/recovery/{verif_ids[0]}/decision",
        ]
        for _ in range(15):
            for ep in eps:
                ta = time.perf_counter()
                resp = client.get(ep, headers=viewer_h)
                api_lats.append((time.perf_counter() - ta) * 1000.0)
                if resp.status_code >= 400:
                    api_errors += 1
    api_wall_s = max(1e-6, time.perf_counter() - t_api)

    # PostgreSQL transaction rollback safety probe
    with transaction_scope(inc_svc.session_factory) as s:
        before_cnt = int(s.execute(text("SELECT COUNT(*) FROM recovery_verifications")).scalar_one())
    try:
        with transaction_scope(inc_svc.session_factory) as s:
            s.add(
                RecoveryVerificationRecord(
                    idempotency_key=f"bm7-rb-{uuid.uuid4().hex[:6]}",
                    incident_id=inc_svc.list_incidents(limit=1).incidents[0].id,
                    affected_services=["checkout-service"],
                    status="PENDING",
                    decision_reason="Rollback probe",
                )
            )
            s.flush()
            raise RuntimeError("bm7_force_rb")
    except RuntimeError:
        pass
    with transaction_scope(inc_svc.session_factory) as s:
        after_cnt = int(s.execute(text("SELECT COUNT(*) FROM recovery_verifications")).scalar_one())

    rem_svc.shutdown()
    rss_end = round(proc.memory_info().rss / (1024 * 1024), 2)

    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "environment_mode": "SYNTHETIC_SIMULATED_POSTGRES_16",
        "recovery_quality": {
            "scenarios_evaluated": len(scenarios),
            "decision_accuracy": round(correct / len(scenarios), 4),
            "false_recovery_rate": round(false_recoveries / len(scenarios), 4),
            "false_non_recovery_rate": round(false_non_recoveries / len(scenarios), 4),
            "inconclusive_rate": round(inconclusive_cnt / len(scenarios), 4),
            "partial_recovery_detection_rate": round(partial_detected / max(1, partial_expected), 4),
            "p50_ms": _pct(latencies_ms, 0.50),
            "p95_ms": _pct(latencies_ms, 0.95),
            "mean_ms": round(sum(latencies_ms) / max(1, len(latencies_ms)), 3),
        },
        "slo": {
            "checks_total": slo_total,
            "passed": slo_passed,
            "insufficient": slo_insufficient,
            "compliance_rate": round(slo_passed / max(1, slo_total), 4),
        },
        "nats_resilience": nats_res,
        "api": {
            "requests": len(api_lats),
            "errors": api_errors,
            "throughput_rps": round(len(api_lats) / api_wall_s, 2),
            "p50_ms": _pct(api_lats, 0.50),
            "p95_ms": _pct(api_lats, 0.95),
            "p99_ms": _pct(api_lats, 0.99),
        },
        "reliability": {
            "transaction_rollback_correct": before_cnt == after_cnt,
            "regressions_detected": rec_svc.stats.regressions_detected,
        },
        "scenarios": scenario_rows,
        "rss_start_mb": rss_start,
        "rss_end_mb": rss_end,
    }


if __name__ == "__main__":
    print(json.dumps(run_recovery_benchmark(), indent=2))
