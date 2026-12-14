"""Regression tests for Sprint 03 production concurrency, pool saturation, and fault-injection invariants."""

import asyncio
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.incidents.models import EvidenceRecord, IncidentRecord
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import DuplicateActiveInvestigationError, InvestigationService
from app.main import create_app
from app.recovery.schemas import (
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    VerificationWindowConfig,
)
from app.recovery.service import RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import DuplicateExecutionError, RemediationService
from app.telemetry.services.telemetry_service import TelemetryService
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError


def _make_candidate(cid: str, *, svc: str) -> CorrelatedIncidentCandidate:
    now = datetime.now(UTC)
    sig = DetectionSignal(
        signal_id=f"sig-{cid}-{uuid.uuid4().hex[:6]}",
        event_id=f"evt-{cid}-{uuid.uuid4().hex[:6]}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=now,
        service_name=svc,
        host="node-01",
        resource_id=svc,
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=94.0,
        expected_value=22.0,
        threshold=80.0,
        deviation=14.0,
        confidence=0.90,
        evidence_ids=[f"evt-{cid}"],
        source_dataset="prod_validation_test",
        source_type="metric",
        explanation=f"{svc} CPU sustained 94% requiring restart_service",
    )
    return CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=now,
        last_seen=now,
        affected_services=[svc],
        affected_resources=[svc],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.90,
    )


def _wal_incident_service(tmp_path: Path, name: str = "prod_val.db") -> IncidentService:
    settings = Settings(
        app_env="eval",
        database_url=f"sqlite+pysqlite:///{(tmp_path / name).as_posix()}",
        nats_enabled=False,
    )
    svc = IncidentService(settings)
    svc.initialize_schema_and_seed()
    with transaction_scope(svc.session_factory) as s:
        s.execute(text("PRAGMA journal_mode=WAL"))
        s.execute(text("PRAGMA busy_timeout=5000"))
    return svc


def test_concurrent_distinct_incident_creation_unique_numbers(tmp_path: Path) -> None:
    """Eight threads creating distinct incidents must allocate unique INC-xxxxxx IDs without IntegrityError."""
    inc_svc = _wal_incident_service(tmp_path, "distinct.db")
    try:
        barrier = threading.Barrier(8)
        lock = threading.Lock()
        results: list[tuple[str, str]] = []
        errors: list[str] = []

        def _worker(idx: int) -> None:
            barrier.wait()
            try:
                resp = inc_svc.process_candidate(_make_candidate(f"dist-{idx}", svc=f"svc-{idx}"), actor=f"w-{idx}")
                with lock:
                    results.append((resp.incident_id, resp.incident_number))
            except Exception as exc:
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, range(8)))

        assert errors == []
        assert len({r[0] for r in results}) == 8
        assert len({r[1] for r in results}) == 8
        with transaction_scope(inc_svc.session_factory) as s:
            assert s.query(IncidentRecord).count() == 8
    finally:
        inc_svc.engine.dispose()


def test_concurrent_duplicate_candidate_idempotency(tmp_path: Path) -> None:
    """Ten threads submitting the exact same candidate_id must produce exactly one incident."""
    inc_svc = _wal_incident_service(tmp_path, "dup.db")
    try:
        cand = _make_candidate("dup-race-1", svc="dup-svc")
        barrier = threading.Barrier(10)
        lock = threading.Lock()
        actions: list[str] = []
        errors: list[str] = []

        def _worker(_: int) -> None:
            barrier.wait()
            try:
                out = inc_svc.process_candidate(cand, actor="dup-worker")
                with lock:
                    actions.append(out.action)
            except Exception as exc:
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")

        with ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(_worker, range(10)))

        assert errors == []
        assert actions.count("created") == 1
        assert actions.count("duplicate_suppressed") == 9
        with transaction_scope(inc_svc.session_factory) as s:
            assert s.query(IncidentRecord).filter(IncidentRecord.primary_service == "dup-svc").count() == 1
    finally:
        inc_svc.engine.dispose()


def test_concurrent_evidence_insertion_zero_loss(tmp_path: Path) -> None:
    """Concurrent merges targeting the same incident must persist all unique provenance records."""
    inc_svc = _wal_incident_service(tmp_path, "ev.db")
    try:
        root = inc_svc.process_candidate(_make_candidate("ev-root", svc="ev-svc"), actor="init")
        errors: list[str] = []
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            try:
                inc_svc.process_candidate(_make_candidate(f"ev-item-{idx}", svc="ev-svc"), actor=f"w-{idx}")
            except Exception as exc:
                with lock:
                    errors.append(str(exc))

        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_worker, range(12)))

        assert errors == []
        with transaction_scope(inc_svc.session_factory) as s:
            cnt = s.query(EvidenceRecord).filter(EvidenceRecord.incident_id == root.incident_id).count()
            assert cnt == 13
    finally:
        inc_svc.engine.dispose()


def test_concurrent_investigation_dedup_guard_no_toctou(tmp_path: Path) -> None:
    """Concurrent start_investigation_record calls for one incident must admit only one active record."""
    inc_svc = _wal_incident_service(tmp_path, "inv_dedup.db")
    try:
        inv_svc = InvestigationService(inc_svc.settings, incident_service=inc_svc, llm=MockInvestigationLLM())
        inv_svc.ensure_schema()
        inc_id = inc_svc.process_candidate(_make_candidate("inv-c-1", svc="inv-svc"), actor="triage").incident_id

        barrier = threading.Barrier(6)
        lock = threading.Lock()
        created = 0
        blocked = 0

        def _worker(_: int) -> None:
            nonlocal created, blocked
            barrier.wait()
            try:
                inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
                with lock:
                    created += 1
            except DuplicateActiveInvestigationError:
                with lock:
                    blocked += 1

        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_worker, range(6)))

        assert created == 1
        assert blocked == 5
    finally:
        inc_svc.engine.dispose()


def test_connection_pool_saturation_and_clean_recovery(tmp_path: Path) -> None:
    """QueuePool saturation must fail fast with TimeoutError and recover once connections return."""
    eng = create_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'pool.db').as_posix()}",
        pool_size=2,
        max_overflow=1,
        pool_timeout=0.15,
        connect_args={"check_same_thread": False},
    )
    try:
        held = [eng.connect(), eng.connect(), eng.connect()]
        with pytest.raises(SQLAlchemyTimeoutError):
            _ = eng.connect()
        for conn in held:
            conn.close()
        with eng.connect() as recovered:
            assert recovered.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        eng.dispose()


def test_telemetry_gap_and_remediation_timeout_safety_invariants(tmp_path: Path) -> None:
    """Missing telemetry never yields RECOVERED, timeout yields TIMED_OUT, and duplicate executions are blocked."""
    inc_svc = _wal_incident_service(tmp_path, "safety.db")
    inv_svc = InvestigationService(inc_svc.settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(inc_svc.settings, incident_service=inc_svc)
    rec_svc = RecoveryVerificationService(inc_svc.settings, incident_service=inc_svc)
    try:
        iid = inc_svc.process_candidate(_make_candidate("safe-1", svc="safe-svc"), actor="det").incident_id
        inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid))
        detail = inv_svc.execute_investigation_sync(inv.id)
        assert detail.status == "ACCEPTED"

        plan = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=detail.id, proposed_action="restart_service")
        )
        rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="op:test"))
        rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:test", reason="Verified evidence"))
        exec_res = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="exec:test"))

        with pytest.raises(DuplicateExecutionError):
            rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="exec:test"))

        ver_gap = rec_svc.verify_recovery(
            RecoveryVerificationCreate(
                incident_id=iid,
                remediation_id=plan.id,
                execution_id=exec_res.id,
                idempotency_key="gap-check",
                affected_services=["safe-svc"],
                window_config=VerificationWindowConfig(min_samples=3, min_sustained_seconds=60.0),
                telemetry=RecoveryTelemetryBundle(telemetry_healthy=False, service_health=[], envelopes=[]),
                created_by="verifier:test",
            )
        )
        assert ver_gap.status == "INCONCLUSIVE"

        ver_to = rec_svc.verify_recovery(
            RecoveryVerificationCreate(
                incident_id=iid,
                remediation_id=plan.id,
                execution_id=exec_res.id,
                idempotency_key="timeout-check",
                affected_services=["safe-svc"],
                window_config=VerificationWindowConfig(
                    min_samples=3, min_sustained_seconds=60.0, max_duration_seconds=300.0
                ),
                telemetry=RecoveryTelemetryBundle(elapsed_seconds=350.0),
                created_by="verifier:test",
            )
        )
        assert ver_to.status == "TIMED_OUT"
        assert inc_svc.get_incident_detail(iid).status not in {"RESOLVED", "CLOSED"}

        iid2 = inc_svc.process_candidate(_make_candidate("safe-to", svc="to-svc"), actor="det").incident_id
        inv2 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid2))
        det2 = inv_svc.execute_investigation_sync(inv2.id)
        plan2 = rem_svc.create_plan_from_investigation(
            FromInvestigationRequest(investigation_id=det2.id, proposed_action="restart_service")
        )
        rem_svc.request_approval(plan2.id, ApprovalRequestInput(requested_by="op:test"))
        rem_svc.approve_plan(plan2.id, ApprovalDecisionInput(reviewed_by="lead:test", reason="Timeout test"))
        rem_svc.adapter.timeout_targets.add("to-svc")
        exec2 = rem_svc.execute_plan(plan2.id, ExecutionRequestInput(executed_by="exec:test"))
        rem_svc.adapter.timeout_targets.discard("to-svc")
        assert exec2.status == "TIMED_OUT"
    finally:
        rem_svc.shutdown()
        inc_svc.engine.dispose()


def test_nats_unavailable_fast_degraded_startup_and_partial_health(tmp_path: Path) -> None:
    """Offline NATS degrades quickly without blocking startup, and platform health reports partial status cleanly."""
    s = Settings(
        app_env="eval",
        database_url=f"sqlite+pysqlite:///{(tmp_path / 'nats_deg.db').as_posix()}",
        nats_enabled=True,
        nats_url="nats://127.0.0.1:14222",
        nats_connect_timeout_s=0.2,
        ollama_base_url="http://127.0.0.1:19999",
        prometheus_base_url="http://127.0.0.1:19991",
        loki_base_url="http://127.0.0.1:19992",
        tempo_base_url="http://127.0.0.1:19993",
        otel_health_url="http://127.0.0.1:19994",
        observability_probe_connect_timeout_s=0.1,
        observability_probe_read_timeout_s=0.15,
        observability_probe_retries=0,
    )
    tel = TelemetryService(s)
    t0 = time.perf_counter()
    asyncio.run(tel.startup())
    elapsed_s = time.perf_counter() - t0
    h = tel.get_health()
    assert h.status == "degraded"
    assert h.nats_connected is False
    assert elapsed_s < 2.5

    app = create_app(
        Settings(
            app_env="eval",
            database_url=s.database_url,
            nats_enabled=False,
            prometheus_base_url=s.prometheus_base_url,
            loki_base_url=s.loki_base_url,
            tempo_base_url=s.tempo_base_url,
            otel_health_url=s.otel_health_url,
            ollama_base_url=s.ollama_base_url,
            observability_probe_connect_timeout_s=0.1,
            observability_probe_read_timeout_s=0.15,
            observability_probe_retries=0,
        )
    )
    with TestClient(app) as client:
        ph = client.get("/api/v1/platform/health").json()
    comps = {c["component"]: c["status"] for c in ph["components"]}
    assert comps["Detection Engine"] == "healthy"
    assert comps["Prometheus"] == "unavailable"
