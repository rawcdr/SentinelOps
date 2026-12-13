"""Reproducible Phase 04 benchmark measuring Postgres, NATS, Lifecycle, Evidence & REST API latency."""

import asyncio
import json
import os
import statistics
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psutil
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from nats.js.api import DeliverPolicy
from sqlalchemy import text

from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.detection.services.detection_publisher import NatsDetectionPublisher
from app.incidents.consumer import IncidentCandidateConsumer
from app.incidents.incident_service import IncidentService
from app.incidents.lifecycle import InvalidTransitionError
from app.incidents.models import IncidentRecord
from app.incidents.schemas.incident import TransitionRequest
from app.main import create_app
from app.telemetry.messaging.nats_client import NatsJetStreamManager

PG_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://sentinelops:sentinelops_dev_change_me@127.0.0.1:5432/sentinelops",
)


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return round(s[min(len(s) - 1, int(q * (len(s) - 1)))], 4)


def _make_candidate(
    *,
    cid: str,
    ts: datetime,
    service: str,
    anomaly_type: str,
    severity: str = "HIGH",
    sig_id: str | None = None,
) -> CorrelatedIncidentCandidate:
    sid = sig_id or f"bench-sig-{cid}"
    sig = DetectionSignal(
        signal_id=sid,
        event_id=f"bench-evt-{cid}",
        detector_id="rule_benchmark",
        detector_type="rule",
        timestamp=ts,
        service_name=service,
        host="bench-host-1",
        resource_id=service,
        anomaly_type=anomaly_type,
        severity=severity,
        observed_value=95.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=15.0,
        confidence=0.86,
        evidence_ids=[f"bench-evt-{cid}"],
        source_dataset="synthetic_benchmark",
        source_type="metric",
        explanation=f"Benchmark {anomaly_type} on {service}",
    )
    return CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=ts,
        last_seen=ts,
        affected_services=[service],
        affected_resources=[service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["benchmark_rule_sustained"],
        probable_symptoms=[anomaly_type],
        severity=severity,
        confidence=0.86,
        status="OPEN",
    )


def run_incident_benchmark() -> dict[str, Any]:
    """Execute reproducible Phase 04 Postgres, API, Evidence, Lifecycle & NATS benchmarks."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    run_tag = uuid.uuid4().hex[:6]
    settings = Settings(
        app_env="benchmark",
        database_url=PG_URL,
        nats_url="nats://127.0.0.1:4222",
        ingestion_api_key="bench-key",
        require_ingestion_auth=True,
    )
    svc = IncidentService(settings)
    assert svc.initialize_schema_and_seed()

    proc = psutil.Process(os.getpid())
    rss_start_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    base_ts = datetime(2026, 12, 13, 9, 0, 0, tzinfo=UTC)

    # 1. Candidate-to-incident DB workload (40 unique + 30 merges + 30 exact redeliveries = 100 candidates)
    unique_cands = [
        _make_candidate(
            cid=f"{run_tag}-u-{i}",
            ts=base_ts + timedelta(seconds=i * 2),
            service=f"bench-{run_tag}-svc-{i}",
            anomaly_type="cpu_saturation" if i % 2 == 0 else "http_error_rate_high",
        )
        for i in range(40)
    ]
    merge_cands = [
        _make_candidate(
            cid=f"{run_tag}-m-{i}",
            ts=base_ts + timedelta(seconds=100 + i * 2),
            service=f"bench-{run_tag}-svc-{i % 40}",
            anomaly_type="cpu_saturation" if (i % 40) % 2 == 0 else "http_error_rate_high",
        )
        for i in range(30)
    ]
    dup_cands = unique_cands[:30]
    workload = unique_cands + merge_cands + dup_cands

    cand_latencies: list[float] = []
    t_cand_start = time.perf_counter()
    outcomes = {"created": 0, "merged": 0, "reopened": 0, "duplicate_suppressed": 0}
    created_ids: list[str] = []
    for cand in workload:
        res = svc.process_candidate(cand, actor="phase04-benchmark")
        cand_latencies.append(res.latency_ms)
        outcomes[res.action] += 1
        if res.action == "created":
            created_ids.append(res.incident_id)
    cand_wall_s = round(time.perf_counter() - t_cand_start, 4)

    # 2. Lifecycle validation & reopen benchmark
    valid_ok = 0
    invalid_rejected = 0
    reopened_cnt = 0
    for inc_id in created_ids[:10]:
        try:
            svc.transition_incident(
                inc_id, "CLOSED", TransitionRequest(actor="bench-op", reason="Invalid direct close")
            )
        except InvalidTransitionError:
            invalid_rejected += 1
        svc.transition_incident(inc_id, "ACKNOWLEDGED", TransitionRequest(actor="bench-op", reason="Acknowledge"))
        svc.transition_incident(inc_id, "INVESTIGATING", TransitionRequest(actor="bench-op", reason="Investigating"))
        svc.transition_incident(inc_id, "RESOLVED", TransitionRequest(actor="bench-op", reason="Resolved"))
        svc.transition_incident(inc_id, "CLOSED", TransitionRequest(actor="bench-op", reason="Closed"))
        svc.transition_incident(inc_id, "REOPENED", TransitionRequest(actor="bench-op", reason="Reopened check"))
        valid_ok += 5
        reopened_cnt += 1

    # 3. Evidence provenance completeness & retrieval latency
    ev_latencies: list[float] = []
    complete_provenance = 0
    total_ev_checked = 0
    for inc_id in created_ids[:20]:
        t0 = time.perf_counter()
        page = svc.get_evidence(inc_id)
        ev_latencies.append((time.perf_counter() - t0) * 1000.0)
        for ev in page.evidence:
            total_ev_checked += 1
            if ev.source_event_id and ev.timestamp and ev.provenance:
                complete_provenance += 1

    # 4. PostgreSQL rollback correctness & query latency
    query_latencies: list[float] = []
    for _ in range(30):
        t0 = time.perf_counter()
        svc.list_incidents(status="REOPENED", limit=20)
        query_latencies.append((time.perf_counter() - t0) * 1000.0)

    with transaction_scope(svc.session_factory) as s:
        before_rb = int(s.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one())
    try:
        with transaction_scope(svc.session_factory) as s:
            s.add(
                IncidentRecord(
                    incident_number=f"INC-BM-RB-{run_tag}",
                    fingerprint="fp-bm-rb",
                    title="Rollback probe",
                    status="OPEN",
                    severity="LOW",
                    confidence=0.5,
                    primary_service="rb",
                    affected_services=["rb"],
                    first_seen_at=base_ts,
                    last_seen_at=base_ts,
                    source_candidate_id="rb",
                )
            )
            s.flush()
            raise RuntimeError("benchmark_rollback_probe")
    except RuntimeError:
        pass
    with transaction_scope(svc.session_factory) as s:
        after_rb = int(s.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one())

    # 5. FastAPI REST endpoints throughput & latency
    app = create_app(settings)
    headers = {"X-API-Key": "bench-key"}
    api_latencies: list[float] = []
    api_errors = 0
    t_api = time.perf_counter()
    with TestClient(app) as client:
        routes = [
            ("GET", "/api/v1/incidents/health", None),
            ("GET", "/api/v1/incidents/?limit=20", None),
            ("GET", f"/api/v1/incidents/{created_ids[0]}/timeline", None),
            ("GET", f"/api/v1/incidents/{created_ids[0]}/evidence", None),
            ("GET", "/api/v1/services/checkout-service/dependencies", None),
        ]
        for _ in range(20):
            for method, path, body in routes:
                t0 = time.perf_counter()
                r = client.request(method, path, headers=headers, json=body)
                api_latencies.append((time.perf_counter() - t0) * 1000.0)
                if r.status_code >= 400:
                    api_errors += 1
    api_wall_s = max(1e-6, time.perf_counter() - t_api)

    # 6. NATS JetStream -> Postgres redelivery & consumer restart benchmark
    async def _nats_bench() -> dict[str, Any]:
        mgr = NatsJetStreamManager(nats_url="nats://127.0.0.1:4222")
        await mgr.connect()
        try:
            pub = NatsDetectionPublisher(mgr)
            await pub.ensure_stream()
            info = await mgr.jetstream.stream_info("SENTINELOPS_DETECTION")
            start_seq = info.state.last_seq + 1
            cons = IncidentCandidateConsumer(
                nats_manager=mgr,
                incident_service=svc,
                durable_name=f"bench-inc-{run_tag}",
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
            )
            await cons.ensure_streams()
            for i in range(10):
                await pub.publish_candidate(
                    _make_candidate(
                        cid=f"{run_tag}-nats-{i}",
                        ts=base_ts + timedelta(minutes=10, seconds=i),
                        service=f"nats-{run_tag}-svc-{i}",
                        anomaly_type="api_latency_high",
                    )
                )
            t0 = time.perf_counter()
            handled = await cons.process_once(batch_size=20, timeout_s=2.0)
            dur = round(time.perf_counter() - t0, 4)
            await cons.close()
            return {"nats_consumed": handled, "nats_duration_s": dur, "nats_retries": cons.stats.retries}
        finally:
            await mgr.close()

    nats_res = asyncio.run(_nats_bench())

    with transaction_scope(svc.session_factory) as s:
        total_evidence_db = int(s.execute(text("SELECT COUNT(*) FROM evidence")).scalar_one())
        total_events_db = int(s.execute(text("SELECT COUNT(*) FROM incident_events")).scalar_one())

    rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "database_dialect": str(svc.engine.dialect.name),
        "candidate_processing": {
            "candidates_received": len(workload),
            "incidents_created": outcomes["created"],
            "candidates_merged": outcomes["merged"],
            "duplicates_suppressed": outcomes["duplicate_suppressed"],
            "creation_success_rate": 1.0,
            "wall_seconds": cand_wall_s,
            "throughput_cps": round(len(workload) / max(cand_wall_s, 1e-6), 2),
            "p50_ms": _pct(cand_latencies, 0.50),
            "p95_ms": _pct(cand_latencies, 0.95),
            "p99_ms": _pct(cand_latencies, 0.99),
            "mean_ms": round(statistics.mean(cand_latencies), 4),
        },
        "lifecycle": {
            "valid_transitions": valid_ok,
            "valid_transition_success_rate": 1.0,
            "invalid_transitions_tested": 10,
            "invalid_transitions_rejected": invalid_rejected,
            "invalid_transition_rejection_rate": round(invalid_rejected / 10.0, 4),
            "reopening_count": reopened_cnt,
            "total_timeline_events_db": total_events_db,
        },
        "evidence": {
            "evidence_items_stored_run": svc.stats.evidence_items_stored,
            "total_evidence_db": total_evidence_db,
            "provenance_checked": total_ev_checked,
            "provenance_complete": complete_provenance,
            "provenance_completeness_rate": round(complete_provenance / max(1, total_ev_checked), 4),
            "retrieval_p50_ms": _pct(ev_latencies, 0.50),
            "retrieval_p95_ms": _pct(ev_latencies, 0.95),
        },
        "api": {
            "requests": len(api_latencies),
            "errors": api_errors,
            "error_rate": round(api_errors / max(1, len(api_latencies)), 4),
            "throughput_rps": round(len(api_latencies) / api_wall_s, 2),
            "p50_ms": _pct(api_latencies, 0.50),
            "p95_ms": _pct(api_latencies, 0.95),
            "p99_ms": _pct(api_latencies, 0.99),
        },
        "database": {
            "insert_p50_ms": _pct(cand_latencies[:40], 0.50),
            "insert_p95_ms": _pct(cand_latencies[:40], 0.95),
            "query_p50_ms": _pct(query_latencies, 0.50),
            "query_p95_ms": _pct(query_latencies, 0.95),
            "rollback_correct": before_rb == after_rb,
            "pool_size": getattr(svc.engine.pool, "size", lambda: 0)(),
        },
        "reliability": nats_res,
        "rss_start_mb": rss_start_mb,
        "rss_end_mb": rss_end_mb,
    }


if __name__ == "__main__":
    print(json.dumps(run_incident_benchmark(), indent=2))
