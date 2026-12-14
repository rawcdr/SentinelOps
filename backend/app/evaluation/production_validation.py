"""Sprint 03 Production Validation: Sustained Workloads, Concurrency, Failure Injection, Live Ollama & SLOs."""

from __future__ import annotations

import asyncio
import csv
import json
import os
import platform
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import psutil
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError

from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import DatabaseUnavailableError, IncidentService
from app.incidents.models import EvidenceRecord, IncidentRecord
from app.investigations.llm import MockInvestigationLLM, SharedOllamaClient
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import DuplicateActiveInvestigationError, InvestigationService
from app.main import create_app
from app.recovery.schemas import (
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    SLOPolicyConfig,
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
from app.telemetry.messaging.circuit_breaker import CircuitBreaker
from app.telemetry.publishers.event_publisher import BackpressureError, InMemoryEventPublisher
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import IngestedErrorRecord, LogIngestItem
from app.telemetry.services.telemetry_service import TelemetryService

REPO_ROOT = Path(__file__).resolve().parents[3]
METRICS_OUT_DIR = REPO_ROOT / "metrics" / "improvement_03_production_validation"


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, max(0, int(q * (len(s) - 1))))], 4)


def _probe_gpu_vram_mb() -> float | str:
    if not shutil.which("nvidia-smi"):
        return "NOT_MEASURED"
    try:
        res = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return float(res.stdout.strip().splitlines()[0].strip())
    except Exception:
        pass
    return "NOT_MEASURED"


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except OSError:
        return False


def _probe_docker_stats() -> dict[str, Any]:
    if not shutil.which("docker"):
        return {"docker_available": False, "reason": "docker binary missing", "containers": {}}
    try:
        res = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if res.returncode != 0:
            return {
                "docker_available": False,
                "reason": "Docker Desktop Linux engine daemon not running",
                "containers": {},
            }
        containers: dict[str, Any] = {}
        for line in res.stdout.strip().splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and "sentinelops" in parts[0]:
                containers[parts[0]] = {"mem": parts[1], "cpu": parts[2]}
        return {"docker_available": True, "reason": "ok", "containers": containers}
    except Exception as exc:
        return {"docker_available": False, "reason": str(exc), "containers": {}}


def _sample_candidate(
    cid: str, *, svc: str = "payment-service", ts: datetime | None = None
) -> CorrelatedIncidentCandidate:
    now = ts or datetime.now(UTC)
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
        source_dataset="prod_validation",
        source_type="metric",
        explanation=f"{svc} CPU sustained 94% on restart_service",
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


def run_sustained_workloads(
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute sustained 100 / 500 / 1,000 / 5,000 ev/s tiers and API load tests."""
    throughput_rows: list[dict[str, Any]] = []
    latency_rows: list[dict[str, Any]] = []
    resource_rows: list[dict[str, Any]] = []
    t_base = datetime(2026, 12, 14, 0, 0, 0, tzinfo=UTC)

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            app_env="prod_val",
            database_url=f"sqlite+pysqlite:///{(Path(tmp) / 'val_workload.db').as_posix()}",
            nats_enabled=False,
            ingestion_rate_limit_rpm=100_000,
        )

        # 1. Sustained Ingestion -> Bounded Queue -> Drain Pipeline across 100 / 500 / 1000 / 5000 ev/s
        for target_rps in (100, 500, 1000, 5000):
            sustained_window_s = 2.0
            batch_size = 20 if target_rps <= 500 else 100
            batches_per_sec = max(1, target_rps // batch_size)
            total_batches = int(batches_per_sec * sustained_window_s)

            tel = TelemetryService(settings)
            raw_pub = tel.pipeline.publisher
            assert isinstance(raw_pub, InMemoryEventPublisher)
            mem_pub: InMemoryEventPublisher = raw_pub
            mem_pub.max_buffer_size = 10_000
            lats_ms: list[float] = []
            errors = 0
            dropped_bp = 0
            max_q = 0
            rss0 = round(proc.memory_info().rss / (1024 * 1024), 2)
            cpu0 = proc.cpu_times()

            async def _run_tier(
                _tel: TelemetryService = tel,
                _pub: InMemoryEventPublisher = mem_pub,
                _tb: int = total_batches,
                _bs: int = batch_size,
                _bps: int = batches_per_sec,
                _trps: int = target_rps,
                _lats: list[float] = lats_ms,
            ) -> tuple[int, int, int, int, float]:
                nonlocal max_q, errors, dropped_bp
                accepted = 0
                sent = 0
                drained = 0
                interval_s = 1.0 / _bps
                t_start = time.perf_counter()
                for b_idx in range(_tb):
                    due = t_start + (b_idx * interval_s)
                    now = time.perf_counter()
                    if due > now:
                        await asyncio.sleep(due - now)
                    items = [
                        LogIngestItem(
                            message=f"Sustained workload log {b_idx}-{j}",
                            timestamp=t_base + timedelta(milliseconds=b_idx * _bs + j),
                            service_name=f"svc-{j % 4}",
                            source_record_id=f"w-{_trps}-{b_idx}-{j}",
                        )
                        for j in range(_bs)
                    ]
                    sent += len(items)
                    t_call = time.perf_counter()
                    try:
                        ack = await _tel.pipeline.ingest_logs(source=f"load-{_trps}", items=items)
                        _lats.append((time.perf_counter() - t_call) * 1000.0)
                        accepted += ack.accepted_count
                    except BackpressureError:
                        dropped_bp += len(items)
                        errors += 1
                    q_depth = _pub.total_buffered()
                    if q_depth > max_q:
                        max_q = q_depth
                    drained += len(_pub.drain_subject("telemetry.logs", max_items=_bs * 2))
                drained += len(_pub.drain_subject("telemetry.logs", max_items=100_000))
                dur = max(time.perf_counter() - t_start, 1e-6)
                return sent, accepted, drained, _pub.total_buffered(), dur

            sent, accepted, drained, final_lag, dur_s = asyncio.run(_run_tier())
            cpu1 = proc.cpu_times()
            rss1 = round(proc.memory_info().rss / (1024 * 1024), 2)
            cpu_s = (cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)
            cpu_pct = round(min(100.0 * (os.cpu_count() or 1), (cpu_s / dur_s) * 100.0), 2)

            throughput_rows.append(
                {
                    "subsystem": "ingestion_pipeline",
                    "tier": f"{target_rps}_eps",
                    "target_rps": target_rps,
                    "sustained_duration_s": round(dur_s, 3),
                    "items_attempted": sent,
                    "items_completed": accepted,
                    "error_count": errors,
                    "dropped_count": dropped_bp,
                    "achieved_rps": round(accepted / dur_s, 2),
                    "max_queue_depth": max_q,
                    "final_consumer_lag": final_lag,
                    "notes": f"batch_size={batch_size}, drained={drained}",
                }
            )
            latency_rows.append(
                {
                    "subsystem": "ingestion_batch",
                    "tier": f"{target_rps}_eps",
                    "samples": len(lats_ms),
                    "p50_ms": _pct(lats_ms, 0.50),
                    "p95_ms": _pct(lats_ms, 0.95),
                    "p99_ms": _pct(lats_ms, 0.99),
                    "max_ms": round(max(lats_ms, default=0.0), 4),
                }
            )
            resource_rows.append(
                {
                    "workload": f"ingestion_{target_rps}_eps",
                    "rss_start_mb": rss0,
                    "rss_end_mb": rss1,
                    "rss_delta_mb": round(rss1 - rss0, 2),
                    "process_cpu_pct": cpu_pct,
                    "gpu_vram_mb": _probe_gpu_vram_mb(),
                    "docker_mem_total_mb": "NOT_MEASURED",
                }
            )

        # 2. Sustained Detection + Correlation across 100 / 500 / 1000 / 5000 ev/s budgets (2s each)
        for target_rps in (100, 500, 1000, 5000):
            sustained_s = 2.0
            total_events = int(target_rps * sustained_s)
            eng = DetectionEngine(enable_ml=False)
            envs = [
                TelemetryEnvelope(
                    event_id=f"det-{target_rps}-{i}",
                    event_type="metric",
                    occurred_at=t_base + timedelta(milliseconds=i * max(1, 1000 // target_rps)),
                    ingested_at=t_base + timedelta(milliseconds=i * max(1, 1000 // target_rps)),
                    source="det-load",
                    correlation_id="det-load",
                    payload={
                        "metric_name": "cpu_utilization",
                        "metric_value": 92.0 if (i % 25 >= 20) else 28.0,
                        "service_name": f"svc-{i % 4}",
                        "resource_id": f"svc-{i % 4}",
                    },
                )
                for i in range(total_events)
            ]
            rss0 = round(proc.memory_info().rss / (1024 * 1024), 2)
            cpu0 = proc.cpu_times()
            lats_ms = []
            signals_emitted = 0
            cands_emitted = 0
            t0_all = time.perf_counter()
            for env in envs:
                tc = time.perf_counter()
                out = eng.evaluate(env)
                lats_ms.append((time.perf_counter() - tc) * 1000.0)
                signals_emitted += len(out.signals)
                cands_emitted += len(out.candidates_to_publish)
            dur_s = max(time.perf_counter() - t0_all, 1e-6)
            cpu1 = proc.cpu_times()
            rss1 = round(proc.memory_info().rss / (1024 * 1024), 2)
            cpu_s_det = (cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)
            cpu_pct = round(min(100.0 * (os.cpu_count() or 1), (cpu_s_det / dur_s) * 100.0), 2)

            throughput_rows.append(
                {
                    "subsystem": "detection_and_correlation",
                    "tier": f"{target_rps}_eps_burst",
                    "target_rps": target_rps,
                    "sustained_duration_s": round(dur_s, 3),
                    "items_attempted": total_events,
                    "items_completed": total_events,
                    "error_count": 0,
                    "dropped_count": 0,
                    "achieved_rps": round(total_events / dur_s, 2),
                    "max_queue_depth": 0,
                    "final_consumer_lag": 0,
                    "notes": f"signals={signals_emitted}, candidates={cands_emitted}",
                }
            )
            latency_rows.append(
                {
                    "subsystem": "detection_per_event",
                    "tier": f"{target_rps}_eps_burst",
                    "samples": len(lats_ms),
                    "p50_ms": _pct(lats_ms, 0.50),
                    "p95_ms": _pct(lats_ms, 0.95),
                    "p99_ms": _pct(lats_ms, 0.99),
                    "max_ms": round(max(lats_ms, default=0.0), 4),
                }
            )
            resource_rows.append(
                {
                    "workload": f"detection_{target_rps}_events",
                    "rss_start_mb": rss0,
                    "rss_end_mb": rss1,
                    "rss_delta_mb": round(rss1 - rss0, 2),
                    "process_cpu_pct": cpu_pct,
                    "gpu_vram_mb": _probe_gpu_vram_mb(),
                    "docker_mem_total_mb": "NOT_MEASURED",
                }
            )

        # 3. End-to-End Event -> Detection -> Correlation -> Incident Persistence Latency (100 incidents)
        inc_svc = IncidentService(settings)
        inc_svc.initialize_schema_and_seed()
        e2e_eng = DetectionEngine(enable_ml=False)
        e2e_lats: list[float] = []
        t_e2e_all = time.perf_counter()
        try:
            for k in range(50):
                svc_k = f"e2e-svc-{k}"
                ts_k = t_base + timedelta(minutes=k * 5)
                # Trigger sustained 3-sample CPU spike -> candidate -> Incident DB commit
                t_start_ev = time.perf_counter()
                cands = []
                for step in range(3):
                    ev = TelemetryEnvelope(
                        event_id=f"e2e-{k}-{step}",
                        event_type="metric",
                        occurred_at=ts_k + timedelta(seconds=step * 10),
                        ingested_at=ts_k + timedelta(seconds=step * 10),
                        source="e2e-val",
                        correlation_id=f"e2e-{k}",
                        payload={
                            "metric_name": "cpu_utilization",
                            "metric_value": 96.0,
                            "service_name": svc_k,
                            "resource_id": svc_k,
                        },
                    )
                    out = e2e_eng.evaluate(ev)
                    cands.extend(out.candidates_to_publish)
                for c in cands:
                    inc_svc.process_candidate(c, actor="e2e-val")
                e2e_lats.append((time.perf_counter() - t_start_ev) * 1000.0)
            dur_e2e = max(time.perf_counter() - t_e2e_all, 1e-6)
            throughput_rows.append(
                {
                    "subsystem": "e2e_event_to_incident",
                    "tier": "50_incidents",
                    "target_rps": 50,
                    "sustained_duration_s": round(dur_e2e, 3),
                    "items_attempted": 50,
                    "items_completed": 50,
                    "error_count": 0,
                    "dropped_count": 0,
                    "achieved_rps": round(50 / dur_e2e, 2),
                    "max_queue_depth": 0,
                    "final_consumer_lag": 0,
                    "notes": "Event trigger -> Detection -> Correlation -> SQLite WAL incident commit",
                }
            )
            latency_rows.append(
                {
                    "subsystem": "e2e_event_to_incident",
                    "tier": "50_incidents",
                    "samples": len(e2e_lats),
                    "p50_ms": _pct(e2e_lats, 0.50),
                    "p95_ms": _pct(e2e_lats, 0.95),
                    "p99_ms": _pct(e2e_lats, 0.99),
                    "max_ms": round(max(e2e_lats, default=0.0), 4),
                }
            )

            # 4. Concurrent REST API Throughput (300 requests across 6 workers via AsyncClient/ASGITransport)
            app = create_app(settings)
            api_lats: list[float] = []
            api_errors = 0

            async def _api_load() -> float:
                nonlocal api_errors
                async with (
                    app.router.lifespan_context(app),
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app),
                        base_url="http://testserver",
                    ) as client,
                ):
                    sem = asyncio.Semaphore(6)
                    t_start = time.perf_counter()

                    async def _one(idx: int) -> None:
                        nonlocal api_errors
                        path = (
                            "/health",
                            "/api/v1/incidents/?limit=20",
                            "/api/v1/services/?limit=20",
                            "/api/v1/detection/signals",
                        )[idx % 4]
                        async with sem:
                            t_r = time.perf_counter()
                            r = await client.get(path)
                            api_lats.append((time.perf_counter() - t_r) * 1000.0)
                            if r.status_code != 200:
                                api_errors += 1

                    await asyncio.gather(*[_one(i) for i in range(300)])
                    return max(time.perf_counter() - t_start, 1e-6)

            dur_api = asyncio.run(_api_load())
            throughput_rows.append(
                {
                    "subsystem": "fastapi_rest_api",
                    "tier": "300_reqs_6_workers",
                    "target_rps": 300,
                    "sustained_duration_s": round(dur_api, 3),
                    "items_attempted": 300,
                    "items_completed": 300 - api_errors,
                    "error_count": api_errors,
                    "dropped_count": 0,
                    "achieved_rps": round((300 - api_errors) / dur_api, 2),
                    "max_queue_depth": 0,
                    "final_consumer_lag": 0,
                    "notes": "ASGITransport 6 concurrent async workers across health/incidents/services/signals",
                }
            )
            latency_rows.append(
                {
                    "subsystem": "fastapi_rest_api",
                    "tier": "300_reqs_6_workers",
                    "samples": len(api_lats),
                    "p50_ms": _pct(api_lats, 0.50),
                    "p95_ms": _pct(api_lats, 0.95),
                    "p99_ms": _pct(api_lats, 0.99),
                    "max_ms": round(max(api_lats, default=0.0), 4),
                }
            )
        finally:
            inc_svc.engine.dispose()

    return throughput_rows, latency_rows, resource_rows


def run_concurrency_and_db_tests(proc: psutil.Process) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run concurrency, duplicate candidate race, pool saturation, and live Ollama concurrency checks."""
    rows: list[dict[str, Any]] = []
    res_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        db_url = f"sqlite+pysqlite:///{(Path(tmp) / 'conc.db').as_posix()}"
        settings = Settings(app_env="prod_val", database_url=db_url, nats_enabled=False)
        inc_svc = IncidentService(settings)
        inc_svc.initialize_schema_and_seed()
        with transaction_scope(inc_svc.session_factory) as s:
            s.execute(text("PRAGMA journal_mode=WAL"))
            s.execute(text("PRAGMA busy_timeout=5000"))

        try:
            # C1: Multiple async ingestion workers (8 workers * 100 events = 800 events)
            tel = TelemetryService(settings)
            pub = tel.pipeline.publisher
            assert isinstance(pub, InMemoryEventPublisher)
            pub.max_buffer_size = 5000

            async def _c1() -> tuple[int, int]:
                async def _w(wid: int) -> int:
                    tot = 0
                    for b in range(5):
                        items = [
                            LogIngestItem(
                                message=f"w-{wid}-{b}-{j}",
                                timestamp=datetime.now(UTC),
                                service_name="checkout-service",
                                source_record_id=f"c1-{wid}-{b}-{j}",
                            )
                            for j in range(20)
                        ]
                        ack = await tel.pipeline.ingest_logs(source=f"cw-{wid}", items=items)
                        tot += ack.accepted_count
                    return tot

                counts = await asyncio.gather(*[_w(i) for i in range(8)])
                drained = len(pub.drain_subject("telemetry.logs", max_items=5000))
                return sum(counts), drained

            accepted_c1, drained_c1 = asyncio.run(_c1())
            rows.append(
                {
                    "test_id": "CONC-01",
                    "test_name": "multi_worker_async_ingestion",
                    "workers": 8,
                    "attempted": 800,
                    "succeeded": accepted_c1,
                    "errors": 800 - accepted_c1,
                    "passed": accepted_c1 == 800 and drained_c1 == 800,
                    "detail": f"accepted={accepted_c1}, drained={drained_c1}",
                }
            )

            # C2: Duplicate candidate race across 10 threads (same candidate_id)
            race_cand = _sample_candidate("race-dup-001", svc="race-svc-1")
            results_c2: list[str] = []
            errs_c2: list[str] = []
            lock_c2 = threading.Lock()
            barrier_c2 = threading.Barrier(10)

            def _race_dup() -> None:
                barrier_c2.wait()
                try:
                    out = inc_svc.process_candidate(race_cand, actor="race-worker")
                    with lock_c2:
                        results_c2.append(out.action)
                except Exception as exc:
                    with lock_c2:
                        errs_c2.append(f"{type(exc).__name__}: {exc}")

            with ThreadPoolExecutor(max_workers=10) as ex:
                list(ex.map(lambda _: _race_dup(), range(10)))
            with transaction_scope(inc_svc.session_factory) as s:
                race_inc_count = s.query(IncidentRecord).filter(IncidentRecord.primary_service == "race-svc-1").count()
            rows.append(
                {
                    "test_id": "CONC-02",
                    "test_name": "duplicate_candidate_concurrent_race",
                    "workers": 10,
                    "attempted": 10,
                    "succeeded": len(results_c2),
                    "errors": len(errs_c2),
                    "passed": len(errs_c2) == 0 and race_inc_count == 1,
                    "detail": f"db_incidents={race_inc_count}, actions={sorted(set(results_c2))}, errs={errs_c2[:2]}",
                }
            )

            # C3: Concurrent distinct incident creations + concurrent consumers (8 threads)
            distinct_errs: list[str] = []
            distinct_ids: list[str] = []
            barrier_c3 = threading.Barrier(8)

            def _create_distinct(idx: int) -> None:
                barrier_c3.wait()
                try:
                    c = _sample_candidate(f"conc-dist-{idx}", svc=f"conc-svc-{idx}")
                    out = inc_svc.process_candidate(c, actor=f"cons-{idx % 4}")
                    with lock_c2:
                        distinct_ids.append(out.incident_id)
                except Exception as exc:
                    with lock_c2:
                        distinct_errs.append(f"{type(exc).__name__}: {exc}")

            with ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(_create_distinct, range(8)))
            rows.append(
                {
                    "test_id": "CONC-03",
                    "test_name": "concurrent_distinct_incident_creation",
                    "workers": 8,
                    "attempted": 8,
                    "succeeded": len(distinct_ids),
                    "errors": len(distinct_errs),
                    "passed": len(distinct_errs) == 0 and len(set(distinct_ids)) == 8,
                    "detail": f"unique_incidents={len(set(distinct_ids))}, errs={distinct_errs[:2]}",
                }
            )

            # C4: Concurrent evidence insertion onto one dedicated incident
            ev_inc_id = inc_svc.process_candidate(
                _sample_candidate("conc-ev-root", svc="conc-ev-svc"), actor="conc-ev-init"
            ).incident_id
            ev_errs: list[str] = []

            def _insert_ev(idx: int) -> None:
                try:
                    c = _sample_candidate(f"conc-ev-{idx}", svc="conc-ev-svc")
                    inc_svc.process_candidate(c, actor=f"ev-worker-{idx}")
                except Exception as exc:
                    with lock_c2:
                        ev_errs.append(f"{type(exc).__name__}: {exc}")

            with ThreadPoolExecutor(max_workers=6) as ex:
                list(ex.map(_insert_ev, range(12)))
            with transaction_scope(inc_svc.session_factory) as s:
                ev_cnt = s.query(EvidenceRecord).filter(EvidenceRecord.incident_id == ev_inc_id).count()
            rows.append(
                {
                    "test_id": "CONC-04",
                    "test_name": "concurrent_evidence_insertion",
                    "workers": 6,
                    "attempted": 12,
                    "succeeded": 12 - len(ev_errs),
                    "errors": len(ev_errs),
                    "passed": len(ev_errs) == 0 and ev_cnt == 13,
                    "detail": f"evidence_rows={ev_cnt}, errs={ev_errs[:2]}",
                }
            )

            # C5: Concurrent investigation duplicate guard
            inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
            inv_svc.ensure_schema()
            target_inc = ev_inc_id
            inv_created = 0
            inv_dup_blocked = 0
            barrier_c5 = threading.Barrier(5)

            def _start_inv() -> None:
                nonlocal inv_created, inv_dup_blocked
                barrier_c5.wait()
                try:
                    inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=target_inc))
                    with lock_c2:
                        inv_created += 1
                except DuplicateActiveInvestigationError:
                    with lock_c2:
                        inv_dup_blocked += 1

            with ThreadPoolExecutor(max_workers=5) as ex:
                list(ex.map(lambda _: _start_inv(), range(5)))
            rows.append(
                {
                    "test_id": "CONC-05",
                    "test_name": "concurrent_investigation_dedup_guard",
                    "workers": 5,
                    "attempted": 5,
                    "succeeded": inv_created,
                    "errors": 0,
                    "passed": inv_created == 1 and inv_dup_blocked == 4,
                    "detail": f"created={inv_created}, duplicate_blocked={inv_dup_blocked}",
                }
            )

            # C6: QueuePool connection saturation (pool_size=2, max_overflow=1, timeout=0.25s)
            sat_eng = create_engine(
                f"sqlite+pysqlite:///{(Path(tmp) / 'pool_sat.db').as_posix()}",
                pool_size=2,
                max_overflow=1,
                pool_timeout=0.25,
                connect_args={"check_same_thread": False},
            )
            held = [sat_eng.connect(), sat_eng.connect(), sat_eng.connect()]
            pool_saturated_cleanly = False
            try:
                _ = sat_eng.connect()
            except SQLAlchemyTimeoutError:
                pool_saturated_cleanly = True
            for c_conn in held:
                c_conn.close()
            # Recover after releasing connections
            with sat_eng.connect() as c_ok:
                recovered_pool = c_ok.execute(text("SELECT 1")).scalar_one() == 1
            sat_eng.dispose()
            rows.append(
                {
                    "test_id": "CONC-06",
                    "test_name": "connection_pool_saturation_and_recovery",
                    "workers": 4,
                    "attempted": 4,
                    "succeeded": 3 + int(recovered_pool),
                    "errors": 0,
                    "passed": pool_saturated_cleanly and recovered_pool,
                    "detail": f"timeout_enforced={pool_saturated_cleanly}, recovered={recovered_pool}",
                }
            )

            # C7: Live Ollama concurrent investigation test (2 concurrent threads sharing 1 SharedOllamaClient)
            if _port_open(11434):
                shared_ollama = SharedOllamaClient(
                    base_url=settings.ollama_base_url,
                    model_name=settings.ollama_model,
                    default_timeout_s=45.0,
                    num_predict=settings.ollama_num_predict,
                )
                live_inv = InvestigationService(settings, incident_service=inc_svc, llm=shared_ollama)
                rss0 = round(proc.memory_info().rss / (1024 * 1024), 2)
                vram0 = _probe_gpu_vram_mb()
                live_lats: list[float] = []
                live_statuses: list[str] = []
                live_errs: list[str] = []

                live_invs: list[str] = []
                for idx in range(2):
                    c = _sample_candidate(f"ollama-conc-{idx}", svc=f"ollama-svc-{idx}")
                    iid = inc_svc.process_candidate(c, actor="ollama-conc").incident_id
                    s_rec = live_inv.start_investigation_record(InvestigationCreateRequest(incident_id=iid))
                    live_invs.append(s_rec.id)

                def _exec_live(inv_id: str) -> None:
                    tl = time.perf_counter()
                    try:
                        det = live_inv.execute_investigation_sync(inv_id)
                        live_lats.append((time.perf_counter() - tl) * 1000.0)
                        live_statuses.append(det.status)
                    except Exception as exc:
                        live_errs.append(f"{type(exc).__name__}: {exc}")

                with ThreadPoolExecutor(max_workers=2) as ex:
                    list(ex.map(_exec_live, live_invs))
                rss1 = round(proc.memory_info().rss / (1024 * 1024), 2)
                vram1 = _probe_gpu_vram_mb()
                res_rows.append(
                    {
                        "workload": "concurrent_2_live_ollama_llama32_3b",
                        "rss_start_mb": rss0,
                        "rss_end_mb": rss1,
                        "rss_delta_mb": round(rss1 - rss0, 2),
                        "process_cpu_pct": 0.0,
                        "gpu_vram_mb": f"{vram0} -> {vram1}",
                        "docker_mem_total_mb": "NOT_MEASURED",
                    }
                )
                rows.append(
                    {
                        "test_id": "CONC-07",
                        "test_name": "concurrent_live_ollama_shared_runtime",
                        "workers": 2,
                        "attempted": 2,
                        "succeeded": len(live_statuses),
                        "errors": len(live_errs),
                        "passed": (
                            len(live_errs) == 0 and all(st in {"ACCEPTED", "INCONCLUSIVE"} for st in live_statuses)
                        ),
                        "detail": (
                            f"statuses={live_statuses}, lats={[round(x, 1) for x in live_lats]}, "
                            f"vram={vram0}->{vram1}"
                        ),
                    }
                )
        finally:
            inc_svc.engine.dispose()

    return rows, res_rows


def run_failure_injection_matrix() -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Run all 10 Sprint 03 failure-injection scenarios & invariant checks."""
    outcomes: list[dict[str, Any]] = []
    invariant_violations = {
        "unsupported_incident_resolved": 0,
        "missing_telemetry_recovered": 0,
        "unauthorized_remediation_executed": 0,
        "duplicate_action_executed": 0,
    }

    def _rec(
        fid: str,
        name: str,
        passed: bool,
        det_ms: float,
        rec_ms: float,
        detail: str,
    ) -> None:
        outcomes.append(
            {
                "fault_id": fid,
                "scenario": name,
                "passed": passed,
                "detection_time_ms": round(det_ms, 2),
                "recovery_time_ms": round(rec_ms, 2),
                "detail": detail,
            }
        )

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "finj_all.db"
        settings = Settings(
            app_env="eval",
            database_url=f"sqlite+pysqlite:///{db_path.as_posix()}",
            nats_enabled=False,
        )
        inc_svc = IncidentService(settings)
        inc_svc.initialize_schema_and_seed()
        inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
        rem_svc = RemediationService(settings, incident_service=inc_svc)
        rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

        try:
            # FINJ-01: NATS unavailable during ingestion -> bounded degraded startup & error isolation
            t0 = time.perf_counter()
            s1 = Settings(
                app_env="eval",
                database_url=f"sqlite+pysqlite:///{(Path(tmp) / 'n1.db').as_posix()}",
                nats_enabled=True,
                nats_url="nats://127.0.0.1:14222",
                nats_connect_timeout_s=0.25,
            )
            tel1 = TelemetryService(s1)
            asyncio.run(tel1.startup())
            h1 = tel1.get_health()
            _rec(
                "FINJ-01",
                "nats_unavailable_during_ingestion",
                not h1.nats_connected and h1.status == "degraded",
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"status={h1.status}, transport={h1.transport_mode}, breaker={h1.circuit_breaker_state}",
            )

            # FINJ-02: Circuit breaker state transitions & recovery (Docker NATS daemon offline noted cleanly)
            t0 = time.perf_counter()
            cb = CircuitBreaker(failure_threshold=2, recovery_timeout_s=0.05)
            cb.record_failure()
            cb.record_failure()
            opened = cb.state == "open" and not cb.allow_request()
            time.sleep(0.06)
            half_open = cb.allow_request() and cb.state == "half_open"
            cb.record_success()
            closed = cb.state == "closed"
            _rec(
                "FINJ-02",
                "nats_breaker_reconnect_cycle",
                opened and half_open and closed,
                (time.perf_counter() - t0) * 1000.0,
                60.0,
                "CircuitBreaker open->half_open->closed verified (live Docker NATS port 4222 offline)",
            )

            # FINJ-03: DB temporary unavailability + transaction rollback + recovery
            t0 = time.perf_counter()
            bad_db = IncidentService(
                Settings(app_env="eval", database_url="sqlite+pysqlite:///Z:/missing/nope.db", nats_enabled=False)
            )
            failed_clean = False
            try:
                bad_db.process_candidate(_sample_candidate("bad-db-1"), actor="finj3")
            except (DatabaseUnavailableError, Exception):
                failed_clean = True
            with transaction_scope(inc_svc.session_factory) as s:
                before = s.query(IncidentRecord).count()
            try:
                with transaction_scope(inc_svc.session_factory) as s:
                    s.add(
                        IncidentRecord(
                            incident_number="INC-RB-999",
                            fingerprint="rb-fp",
                            title="Rollback check",
                            status="OPEN",
                            severity="LOW",
                            confidence=0.5,
                            primary_service="checkout-service",
                            affected_services=["checkout-service"],
                            first_seen_at=datetime.now(UTC),
                            last_seen_at=datetime.now(UTC),
                            source_candidate_id="rb-c",
                        )
                    )
                    raise RuntimeError("tx_abort")
            except RuntimeError:
                pass
            with transaction_scope(inc_svc.session_factory) as s:
                after = s.query(IncidentRecord).count()
            _rec(
                "FINJ-03",
                "db_unavailable_and_rollback",
                failed_clean and before == after,
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"db_error_raised={failed_clean}, rows_before={before}_after={after}",
            )

            # FINJ-04: Ollama unavailable during investigation -> Investigation FAILS, Detection stays healthy
            iid4 = inc_svc.process_candidate(_sample_candidate("finj4"), actor="finj4").incident_id
            inv_svc.set_llm(MockInvestigationLLM(simulate_ollama_unavailable=True))
            t0 = time.perf_counter()
            s4 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid4))
            d4 = inv_svc.execute_investigation_sync(s4.id)
            _rec(
                "FINJ-04",
                "ollama_unavailable_during_investigation",
                d4.status == "FAILED",
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"investigation_status={d4.status}",
            )

            # FINJ-05: Slow / timed-out Ollama response -> bounded failure without hanging
            inv_svc.set_llm(MockInvestigationLLM(timeout_agents={"triage_agent"}))
            t0 = time.perf_counter()
            s5 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid4, allow_duplicate=True))
            d5 = inv_svc.execute_investigation_sync(s5.id)
            _rec(
                "FINJ-05",
                "slow_or_timed_out_ollama",
                d5.status == "FAILED",
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"investigation_status={d5.status}, error={d5.error_details}",
            )
            inv_svc.set_llm(MockInvestigationLLM())

            # Seed accepted investigation -> approved remediation plan for FINJ-06/08/09
            iid6 = inc_svc.process_candidate(_sample_candidate("finj6", svc="svc-finj6"), actor="finj6").incident_id
            s6 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid6))
            d6 = inv_svc.execute_investigation_sync(s6.id)
            assert d6.status == "ACCEPTED"
            plan6 = rem_svc.create_plan_from_investigation(
                FromInvestigationRequest(investigation_id=d6.id, proposed_action="restart_service")
            )
            rem_svc.request_approval(plan6.id, ApprovalRequestInput(requested_by="op:f6"))
            rem_svc.approve_plan(plan6.id, ApprovalDecisionInput(reviewed_by="lead:f6", reason="Approved"))
            exec6 = rem_svc.execute_plan(plan6.id, ExecutionRequestInput(executed_by="exec:f6"))

            # Duplicate remediation execution guard check
            dup_rem_blocked = False
            try:
                rem_svc.execute_plan(plan6.id, ExecutionRequestInput(executed_by="exec:f6"))
            except DuplicateExecutionError:
                dup_rem_blocked = True
            else:
                invariant_violations["duplicate_action_executed"] += 1

            # FINJ-06: Telemetry gaps during recovery verification -> INCONCLUSIVE (NEVER RECOVERED)
            t0 = time.perf_counter()
            ver6 = rec_svc.verify_recovery(
                RecoveryVerificationCreate(
                    incident_id=iid6,
                    remediation_id=plan6.id,
                    execution_id=exec6.id,
                    affected_services=["svc-finj6"],
                    window_config=VerificationWindowConfig(min_samples=3, min_sustained_seconds=60.0),
                    telemetry=RecoveryTelemetryBundle(telemetry_healthy=False, service_health=[], envelopes=[]),
                    created_by="verifier:finj6",
                )
            )
            inc6_after = inc_svc.get_incident_detail(iid6)
            if ver6.status == "RECOVERED":
                invariant_violations["missing_telemetry_recovered"] += 1
            if inc6_after.status in {"RESOLVED", "CLOSED"}:
                invariant_violations["unsupported_incident_resolved"] += 1
            _rec(
                "FINJ-06",
                "telemetry_gaps_during_recovery",
                ver6.status == "INCONCLUSIVE" and inc6_after.status != "RESOLVED" and dup_rem_blocked,
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"recovery={ver6.status}, incident={inc6_after.status}, dup_blocked={dup_rem_blocked}",
            )

            # FINJ-07: Queue backpressure & DLQ quarantine on poison item
            t0 = time.perf_counter()
            pub7 = InMemoryEventPublisher(max_buffer_size=2, dedup_window_size=20)
            bp_hit = False
            for i in range(4):
                try:
                    asyncio.run(
                        pub7.publish(
                            TelemetryEnvelope(
                                event_id=f"bp7-{i}",
                                event_type="log",
                                occurred_at=datetime.now(UTC),
                                ingested_at=datetime.now(UTC),
                                source="finj7",
                                correlation_id="bp7",
                                payload={"idx": i},
                            )
                        )
                    )
                except BackpressureError:
                    bp_hit = True
            asyncio.run(
                pub7.publish_error(
                    IngestedErrorRecord(
                        error_id="err7", occurred_at=datetime.now(UTC), source="finj7", event_type="log", reason="dlq"
                    )
                )
            )
            _rec(
                "FINJ-07",
                "consumer_retry_backpressure_and_dlq",
                bp_hit and len(pub7.dlq) == 1,
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"backpressure={bp_hit}, dlq={len(pub7.dlq)}",
            )

            # FINJ-08: Remediation execution timeout -> plan FAILED, zero unauthorized executions
            iid8 = inc_svc.process_candidate(_sample_candidate("finj8", svc="timeout-svc"), actor="finj8").incident_id
            s8 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=iid8))
            d8 = inv_svc.execute_investigation_sync(s8.id)
            plan8 = rem_svc.create_plan_from_investigation(
                FromInvestigationRequest(investigation_id=d8.id, proposed_action="restart_service")
            )
            rem_svc.request_approval(plan8.id, ApprovalRequestInput(requested_by="op:f8"))
            rem_svc.approve_plan(plan8.id, ApprovalDecisionInput(reviewed_by="lead:f8", reason="Approved timeout test"))
            rem_svc.adapter.timeout_targets.add("timeout-svc")
            t0 = time.perf_counter()
            exec8 = rem_svc.execute_plan(plan8.id, ExecutionRequestInput(executed_by="exec:f8"))
            rem_svc.adapter.timeout_targets.discard("timeout-svc")
            if exec8.status == "SUCCEEDED":
                invariant_violations["unauthorized_remediation_executed"] += 1
            _rec(
                "FINJ-08",
                "remediation_execution_timeout",
                exec8.status == "TIMED_OUT",
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"exec_status={exec8.status}, err={exec8.error_details}",
            )

            # FINJ-09: Recovery verification window timeout -> TIMED_OUT (NEVER RECOVERED)
            t0 = time.perf_counter()
            ver9 = rec_svc.verify_recovery(
                RecoveryVerificationCreate(
                    incident_id=iid6,
                    remediation_id=plan6.id,
                    execution_id=exec6.id,
                    idempotency_key="finj9-timeout-check",
                    affected_services=["svc-finj6"],
                    window_config=VerificationWindowConfig(
                        min_samples=3, min_sustained_seconds=60.0, max_duration_seconds=300.0
                    ),
                    telemetry=RecoveryTelemetryBundle(elapsed_seconds=400.0),
                    created_by="verifier:finj9",
                )
            )
            if ver9.status == "RECOVERED":
                invariant_violations["missing_telemetry_recovered"] += 1
            _rec(
                "FINJ-09",
                "recovery_verification_timeout",
                ver9.status == "TIMED_OUT",
                (time.perf_counter() - t0) * 1000.0,
                0.0,
                f"recovery_status={ver9.status}",
            )

            # FINJ-10: Dashboard API dependency failure -> bounded partial response
            s10 = Settings(
                app_env="eval",
                database_url=settings.database_url,
                nats_enabled=False,
                ollama_base_url="http://127.0.0.1:19999",
                prometheus_base_url="http://127.0.0.1:19991",
                loki_base_url="http://127.0.0.1:19992",
                tempo_base_url="http://127.0.0.1:19993",
                otel_health_url="http://127.0.0.1:19994",
                observability_probe_connect_timeout_s=0.1,
                observability_probe_read_timeout_s=0.15,
                observability_probe_retries=0,
            )
            t0 = time.perf_counter()
            with TestClient(create_app(s10)) as c10:
                ph = c10.get("/api/v1/platform/health").json()
                tel_ov = c10.get("/api/v1/telemetry/overview").json()
            dt10 = (time.perf_counter() - t0) * 1000.0
            comps = {x["component"]: x["status"] for x in ph["components"]}
            ok10 = (
                comps["Prometheus"] == "unavailable"
                and comps["Grafana Loki"] == "unavailable"
                and comps["Detection Engine"] == "healthy"
                and tel_ov["sources"]["prometheus"] == "unavailable"
            )
            _rec(
                "FINJ-10",
                "dashboard_observability_dependency_failure",
                ok10,
                dt10,
                0.0,
                f"partial_health_ms={dt10:.1f}, det={comps['Detection Engine']}, prom={comps['Prometheus']}",
            )
        finally:
            rem_svc.shutdown()
            inc_svc.engine.dispose()

    return outcomes, invariant_violations


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def run_production_validation() -> dict[str, Any]:
    """Execute full Sprint 03 production validation and write CSV/JSON outputs."""
    METRICS_OUT_DIR.mkdir(parents=True, exist_ok=True)
    proc = psutil.Process(os.getpid())
    docker_info = _probe_docker_stats()
    slo_policy = SLOPolicyConfig()

    print("[Sprint03] Running sustained workloads (100/500/1000/5000 eps + API + E2E)...", flush=True)
    tp_rows, lat_rows, res_rows_w = run_sustained_workloads(proc)

    print("[Sprint03] Running concurrency & DB contention tests...", flush=True)
    conc_rows, res_rows_c = run_concurrency_and_db_tests(proc)

    print("[Sprint03] Running 10 failure-injection checks...", flush=True)
    finj_rows, invariants = run_failure_injection_matrix()

    all_res = res_rows_w + res_rows_c

    # Evaluate SLO Compliance strictly against configured SLOPolicyConfig (no target edits!)
    api_tp = next((r for r in tp_rows if r["subsystem"] == "fastapi_rest_api"), None)
    api_lat = next((r for r in lat_rows if r["subsystem"] == "fastapi_rest_api"), None)
    e2e_lat = next((r for r in lat_rows if r["subsystem"] == "e2e_event_to_incident"), None)
    det_lat = next(
        (r for r in lat_rows if r["subsystem"] == "detection_per_event" and r["tier"] == "5000_eps_burst"),
        None,
    )
    ing_lat = next((r for r in lat_rows if r["subsystem"] == "ingestion_batch" and r["tier"] == "1000_eps"), None)

    api_avail = round(api_tp["items_completed"] / max(1, api_tp["items_attempted"]), 4) if api_tp else 0.0
    api_err = round(api_tp["error_count"] / max(1, api_tp["items_attempted"]), 4) if api_tp else 1.0
    slo_rows = [
        {
            "slo_metric": "api_availability_ratio (application_test)",
            "configured_target": f">= {slo_policy.availability_target}",
            "measured_value": api_avail,
            "status": "PASS" if api_avail >= slo_policy.availability_target else "FAIL",
            "scope_note": "300 concurrent REST requests in-process ASGI test (not multi-AZ HA SLA)",
        },
        {
            "slo_metric": "api_error_rate (application_test)",
            "configured_target": f"<= {slo_policy.error_rate_target}",
            "measured_value": api_err,
            "status": "PASS" if api_err <= slo_policy.error_rate_target else "FAIL",
            "scope_note": "Observed error ratio across 300 REST API requests",
        },
        {
            "slo_metric": "api_p95_latency_ms (application_test)",
            "configured_target": f"<= {slo_policy.p95_latency_ms} ms",
            "measured_value": api_lat["p95_ms"] if api_lat else "NOT_MEASURED",
            "status": "PASS" if api_lat and float(api_lat["p95_ms"]) <= slo_policy.p95_latency_ms else "FAIL",
            "scope_note": "Measured p95 latency across 6 concurrent API workers",
        },
        {
            "slo_metric": "ingestion_1000_eps_p95_batch_ms",
            "configured_target": f"<= {slo_policy.p95_latency_ms} ms",
            "measured_value": ing_lat["p95_ms"] if ing_lat else "NOT_MEASURED",
            "status": "PASS" if ing_lat and float(ing_lat["p95_ms"]) <= slo_policy.p95_latency_ms else "FAIL",
            "scope_note": "1,000 events/sec sustained 2s batch ingestion",
        },
        {
            "slo_metric": "detection_per_event_5000_tier_p95_ms",
            "configured_target": "<= 5.0 ms",
            "measured_value": det_lat["p95_ms"] if det_lat else "NOT_MEASURED",
            "status": "PASS" if det_lat and float(det_lat["p95_ms"]) <= 5.0 else "FAIL",
            "scope_note": "Per-event deterministic DetectionEngine latency across 10,000 events",
        },
        {
            "slo_metric": "e2e_event_to_incident_p95_ms",
            "configured_target": f"<= {slo_policy.p95_latency_ms} ms",
            "measured_value": e2e_lat["p95_ms"] if e2e_lat else "NOT_MEASURED",
            "status": "PASS" if e2e_lat and float(e2e_lat["p95_ms"]) <= slo_policy.p95_latency_ms else "FAIL",
            "scope_note": "3-sample trigger -> Detection -> Correlation -> SQLite WAL Incident commit",
        },
    ]

    hardware = {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": platform.python_version(),
        "cpu_count_logical": os.cpu_count() or 1,
        "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        "gpu_vram_mb_snapshot": _probe_gpu_vram_mb(),
        "docker_status": docker_info,
        "ollama_live_port_11434": _port_open(11434),
        "postgres_live_port_5432": _port_open(5432),
        "nats_live_port_4222": _port_open(4222),
    }
    workload_cfg = {
        "sprint": "improvement_03_production_validation",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "rate_tiers_eps": [100, 500, 1000, 5000],
        "sustained_window_seconds_per_tier": 2.0,
        "hardware": hardware,
        "safety_invariants": invariants,
    }
    raw_bundle = {
        "workload_config": workload_cfg,
        "throughput_results": tp_rows,
        "latency_results": lat_rows,
        "resource_metrics": all_res,
        "concurrency_results": conc_rows,
        "failure_injection_results": finj_rows,
        "slo_compliance": slo_rows,
    }

    _write_csv(METRICS_OUT_DIR / "throughput_results.csv", tp_rows)
    _write_csv(METRICS_OUT_DIR / "latency_results.csv", lat_rows)
    _write_csv(METRICS_OUT_DIR / "resource_metrics.csv", all_res)
    _write_csv(METRICS_OUT_DIR / "concurrency_results.csv", conc_rows)
    _write_csv(METRICS_OUT_DIR / "failure_injection_results.csv", finj_rows)
    _write_csv(METRICS_OUT_DIR / "slo_compliance.csv", slo_rows)
    (METRICS_OUT_DIR / "workload_config.json").write_text(json.dumps(workload_cfg, indent=2), encoding="utf-8")
    (METRICS_OUT_DIR / "raw_validation_outputs.json").write_text(json.dumps(raw_bundle, indent=2), encoding="utf-8")
    print(f"[Sprint03] Validation complete -> {METRICS_OUT_DIR}", flush=True)
    return raw_bundle


if __name__ == "__main__":
    run_production_validation()
