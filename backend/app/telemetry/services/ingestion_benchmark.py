"""Reproducible Phase 02 experiment runner for SAMPLE_RUN, LIVE_SIMULATION, REPLAY_RUN, LOAD_TEST."""

import asyncio
import json
import math
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import psutil
from nats.js.api import DeliverPolicy

from app.config.settings import Settings
from app.telemetry.consumers.durable_consumer import DurableTelemetryConsumer
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.ingestion.pipeline import IngestionPipeline
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.publishers.event_publisher import NatsEventPublisher
from app.telemetry.replay.engine import HistoricalReplayEngine
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import (
    LogIngestItem,
    MetricIngestItem,
    ReplayStartRequest,
    TraceIngestItem,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.services.checkout_service import create_checkout_app  # noqa: E402
from simulator.services.payment_service import create_payment_app  # noqa: E402


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


async def _measure_experiment(
    *,
    exp_id: str,
    run_mode: str,
    source: str,
    nats_url: str,
    otel_traces_url: str,
) -> dict[str, Any]:
    suffix = uuid.uuid4().hex[:6]
    run_source = f"{source}-{suffix}"
    settings = Settings(
        app_env="benchmark",
        nats_enabled=True,
        nats_url=nats_url,
        require_ingestion_auth=False,
    )
    mgr = NatsJetStreamManager(
        nats_url=nats_url,
        stream_name=settings.nats_stream_name,
        dlq_stream_name=settings.nats_dlq_stream_name,
    )
    await mgr.connect()
    start_seq = int((await mgr.jetstream.stream_info(settings.nats_stream_name)).state.last_seq) + 1
    publisher = NatsEventPublisher(mgr)
    pipeline = IngestionPipeline(
        publisher=publisher,
        enricher=DeterministicEventEnricher(environment="benchmark"),
        idempotency_store=BoundedIdempotencyStore(max_size=20_000),
    )

    proc = psutil.Process()
    cpu_t0 = proc.cpu_times()
    wall_start_dt = datetime.now(UTC)
    wall_t0 = time.perf_counter()
    ingest_latencies_ms: list[float] = []
    consume_latencies_ms: list[float] = []

    try:
        if run_mode == "SAMPLE_RUN":
            for i in range(100):
                t0 = time.perf_counter()
                await pipeline.ingest_logs(
                    source=run_source,
                    items=[
                        LogIngestItem(
                            timestamp=datetime.now(UTC),
                            source_service="sample-service",
                            severity="INFO",
                            message=f"sample-log-{suffix}-{i}",
                            source_record_id=f"s-{suffix}-{i}",
                        )
                    ],
                )
                ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            for i in range(50):
                t0 = time.perf_counter()
                await pipeline.ingest_metrics(
                    source=run_source,
                    items=[
                        MetricIngestItem(
                            timestamp=datetime.now(UTC),
                            metric_name="cpu_utilization",
                            metric_value=0.25 + (i * 0.001),
                            service_name="sample-service",
                            source_record_id=f"m-{suffix}-{i}",
                        )
                    ],
                )
                ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            for i in range(50):
                t0 = time.perf_counter()
                await pipeline.ingest_traces(
                    source=run_source,
                    items=[
                        TraceIngestItem(
                            trace_id=f"{suffix}{i:026x}",
                            span_id=f"{suffix}{i+1:010x}",
                            timestamp=datetime.now(UTC),
                            duration=12.5,
                            service_name="sample-service",
                            operation_name="GET /sample",
                        )
                    ],
                )
                ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        elif run_mode == "LIVE_SIMULATION":
            pay_app = create_payment_app(otlp_traces_url=otel_traces_url)
            pay_transport = httpx.ASGITransport(app=pay_app)
            async with httpx.AsyncClient(transport=pay_transport, base_url="http://payment") as pay_cli:
                chk_app = create_checkout_app(http_client=pay_cli, otlp_traces_url=otel_traces_url)
                chk_transport = httpx.ASGITransport(app=chk_app)
                async with httpx.AsyncClient(transport=chk_transport, base_url="http://checkout") as chk_cli:
                    for i in range(50):
                        fail_flag = i % 10 == 9
                        t0 = time.perf_counter()
                        resp = await chk_cli.post(
                            "/checkout",
                            json={
                                "order_id": f"sim-{suffix}-{i}",
                                "amount": 19.99 + i,
                                "simulate_payment_error": fail_flag,
                            },
                        )
                        ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                        await pipeline.ingest_logs(
                            source=run_source,
                            items=[
                                LogIngestItem(
                                    timestamp=datetime.now(UTC),
                                    source_service="checkout-service",
                                    severity="ERROR" if resp.status_code >= 500 else "INFO",
                                    message=f"order sim-{suffix}-{i} status={resp.status_code}",
                                    source_record_id=f"sim-log-{suffix}-{i}",
                                )
                            ],
                        )
                        await pipeline.ingest_metrics(
                            source=run_source,
                            items=[
                                MetricIngestItem(
                                    timestamp=datetime.now(UTC),
                                    metric_name="checkout_http_status",
                                    metric_value=float(resp.status_code),
                                    service_name="checkout-service",
                                    source_record_id=f"sim-met-{suffix}-{i}",
                                )
                            ],
                        )
            pay_app.state.tracer_provider.force_flush()
            chk_app.state.tracer_provider.force_flush()

        elif run_mode == "REPLAY_RUN":
            from app.data.registry.dataset_registry import DatasetRegistry

            engine = HistoricalReplayEngine(
                registry=DatasetRegistry(settings.resolved_peripherals_dir),
                pipeline=pipeline,
                max_rate_rps=5000.0,
            )
            t0 = time.perf_counter()
            await engine.run_blocking(
                ReplayStartRequest(
                    dataset_id="rcaeval_re2",
                    modality="logs",
                    case_id="re2ob_checkoutservice_cpu_1",
                    limit=300,
                    batch_size=50,
                    rate_limit_rps=5000.0,
                )
            )
            ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        elif run_mode == "LOAD_TEST":
            batch_size = 100
            for b in range(10):
                batch_items = [
                    LogIngestItem(
                        timestamp=datetime.now(UTC),
                        source_service="load-generator",
                        severity="INFO",
                        message=f"load-event-{suffix}-{b}-{j}",
                        source_record_id=f"load-{suffix}-{b}-{j}",
                    )
                    for j in range(batch_size)
                ]
                t0 = time.perf_counter()
                await pipeline.ingest_logs(source=run_source, items=batch_items)
                ingest_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        # Consume all published events with DurableTelemetryConsumer
        exp_consumed = 0
        expected_source = "rcaeval_re2" if run_mode == "REPLAY_RUN" else run_source

        async def _sink(env: TelemetryEnvelope) -> None:
            nonlocal exp_consumed
            if env.source == expected_source and env.ingested_at >= wall_start_dt:
                exp_consumed += 1

        consumer = DurableTelemetryConsumer(
            mgr,
            _sink,
            durable_name=f"bench-consumer-{suffix}",
            filter_subject="telemetry.*",
            max_deliver=3,
            deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
            opt_start_seq=start_seq,
        )
        while True:
            ct0 = time.perf_counter()
            handled = await consumer.process_once(batch_size=200, timeout_s=0.4)
            if handled == 0:
                break
            consume_latencies_ms.append((time.perf_counter() - ct0) * 1000.0)
        await consumer.close()

        wall_s = max(time.perf_counter() - wall_t0, 1e-6)
        cpu_t1 = proc.cpu_times()
        cpu_s = round((cpu_t1.user - cpu_t0.user) + (cpu_t1.system - cpu_t0.system), 4)
        stats = pipeline.snapshot_stats()
        stream_info = await mgr.stream_summary()

        return {
            "experiment_id": exp_id,
            "run_mode": run_mode,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "source": source,
            "duration_seconds": round(wall_s, 4),
            "cpu_seconds": cpu_s,
            "peak_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
            "ingestion": stats.model_dump(mode="json"),
            "consumed_events": exp_consumed,
            "total_stream_consumed": consumer.stats.consumed,
            "duplicates_skipped_by_consumer": consumer.stats.duplicates_skipped,
            "events_per_second": round(stats.published_events / wall_s, 2),
            "latency_ms": {
                "p50": _percentile(ingest_latencies_ms, 50),
                "p95": _percentile(ingest_latencies_ms, 95),
                "p99": _percentile(ingest_latencies_ms, 99),
                "consumer_batch_p50_ms": _percentile(consume_latencies_ms, 50),
            },
            "nats_stream": stream_info,
        }
    finally:
        await mgr.close()


async def main() -> None:
    nats_url = "nats://127.0.0.1:4222"
    otel_url = "http://127.0.0.1:4318/v1/traces"
    results = [
        await _measure_experiment(
            exp_id="EXP-P02-20261212-001",
            run_mode="SAMPLE_RUN",
            source="sample-gateway",
            nats_url=nats_url,
            otel_traces_url=otel_url,
        ),
        await _measure_experiment(
            exp_id="EXP-P02-20261212-002",
            run_mode="LIVE_SIMULATION",
            source="checkout-payment-sim",
            nats_url=nats_url,
            otel_traces_url=otel_url,
        ),
        await _measure_experiment(
            exp_id="EXP-P02-20261212-003",
            run_mode="REPLAY_RUN",
            source="rcaeval_re2:re2ob_checkoutservice_cpu_1",
            nats_url=nats_url,
            otel_traces_url=otel_url,
        ),
        await _measure_experiment(
            exp_id="EXP-P02-20261212-004",
            run_mode="LOAD_TEST",
            source="load-test-1000",
            nats_url=nats_url,
            otel_traces_url=otel_url,
        ),
    ]
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
