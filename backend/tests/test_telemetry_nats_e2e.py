"""Integration and E2E tests against live Docker NATS JetStream and OTel Collector."""

import asyncio
import os
import socket
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from app.config.settings import Settings
from app.main import create_app
from app.telemetry.consumers.durable_consumer import DurableTelemetryConsumer
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.replay.engine import HistoricalReplayEngine
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import ReplayStartRequest
from fastapi.testclient import TestClient
from nats.js.api import DeliverPolicy

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.services.checkout_service import create_checkout_app  # noqa: E402
from simulator.services.payment_service import create_payment_app  # noqa: E402


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _nats_available() -> bool:
    return os.getenv("CI") != "true" and _port_open("127.0.0.1", 4222)


def _otel_available() -> bool:
    return os.getenv("CI") != "true" and _port_open("127.0.0.1", 4318)


@pytest.mark.skipif(not _nats_available(), reason="Live NATS JetStream on 127.0.0.1:4222 required")
def test_nats_jetstream_publish_consume_restart_and_dlq() -> None:
    """Verify FastAPI -> NATS JetStream -> DurableConsumer -> restart recovery & DLQ."""
    stream_suffix = uuid.uuid4().hex[:6]
    settings = Settings(
        app_env="test",
        nats_enabled=True,
        nats_url="nats://127.0.0.1:4222",
        ingestion_api_key="live-test-key",
        require_ingestion_auth=True,
    )

    async def _get_next_seq() -> int:
        mgr = NatsJetStreamManager(
            nats_url="nats://127.0.0.1:4222",
            stream_name=settings.nats_stream_name,
            dlq_stream_name=settings.nats_dlq_stream_name,
        )
        await mgr.connect()
        try:
            info = await mgr.jetstream.stream_info(settings.nats_stream_name)
            return int(info.state.last_seq) + 1
        finally:
            await mgr.close()

    start_seq = asyncio.run(_get_next_seq())
    app = create_app(settings)
    headers = {"X-API-Key": "live-test-key"}

    with TestClient(app) as client:
        health = client.get("/api/v1/ingestion/health").json()
        assert health["nats_connected"] is True

        events = [
            {
                "timestamp": "2025-02-01T12:00:00Z",
                "source_service": "checkout-service",
                "severity": "INFO",
                "message": f"live-nats-msg-{i}-{stream_suffix}",
                "source_record_id": f"{stream_suffix}-{i}",
            }
            for i in range(5)
        ]
        res = client.post(
            "/api/v1/ingest/logs",
            headers=headers,
            json={"source": f"live-test-{stream_suffix}", "events": events},
        )
        assert res.status_code == 202
        assert res.json()["published_count"] == 5

    async def _verify_consumer_restart_and_dlq() -> None:
        mgr = NatsJetStreamManager(
            nats_url="nats://127.0.0.1:4222",
            stream_name=settings.nats_stream_name,
            dlq_stream_name=settings.nats_dlq_stream_name,
        )
        await mgr.connect()
        try:
            durable = f"test-durable-{stream_suffix}"
            received: list[str] = []

            async def _handler_first(env: TelemetryEnvelope) -> None:
                if env.source == f"live-test-{stream_suffix}":
                    received.append(env.event_id)

            c1 = DurableTelemetryConsumer(
                mgr,
                _handler_first,
                durable_name=durable,
                filter_subject="telemetry.logs",
                max_deliver=2,
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
            )
            handled1 = await c1.process_once(batch_size=2, timeout_s=1.0)
            assert handled1 == 2 and len(received) == 2
            await c1.close()

            # Restart simulation: new consumer instance with same durable_name recovers remaining 3
            c2 = DurableTelemetryConsumer(
                mgr,
                _handler_first,
                durable_name=durable,
                filter_subject="telemetry.logs",
                max_deliver=2,
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
                idempotency_store=c1.idempotency,
            )
            handled2 = await c2.process_once(batch_size=10, timeout_s=1.0)
            assert handled2 == 3 and len(received) == 5
            await c2.close()

            # Poison message -> retries up to max_deliver=2 then routes to DLQ
            poison_seq = int((await mgr.jetstream.stream_info(settings.nats_stream_name)).state.last_seq) + 1
            poison = TelemetryEnvelope(
                event_id=f"poison-{stream_suffix}",
                event_type="log",
                occurred_at=datetime.now(UTC),
                ingested_at=datetime.now(UTC),
                source=f"poison-test-{stream_suffix}",
                correlation_id="c-poison",
                payload={"message": "boom"},
            )
            await mgr.publish_envelope(poison)

            async def _always_fail(env: TelemetryEnvelope) -> None:
                if env.event_id == f"poison-{stream_suffix}":
                    raise RuntimeError("simulated downstream sink outage")

            c_fail = DurableTelemetryConsumer(
                mgr,
                _always_fail,
                durable_name=f"poison-durable-{stream_suffix}",
                filter_subject="telemetry.logs",
                max_deliver=2,
                ack_wait_s=1.0,
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=poison_seq,
                idempotency_store=BoundedIdempotencyStore(),
            )
            for _ in range(5):
                await c_fail.process_once(batch_size=10, timeout_s=0.6)
                if c_fail.stats.dlq_quarantined >= 1:
                    break
                await asyncio.sleep(0.25)
            await c_fail.close()
            assert c_fail.stats.dlq_quarantined >= 1

            summary = await mgr.stream_summary()
            assert summary["dlq_stream"]["messages"] >= 1
        finally:
            await mgr.close()

    asyncio.run(_verify_consumer_restart_and_dlq())


@pytest.mark.skipif(
    not (_nats_available() and _otel_available()),
    reason="Live NATS (4222) and OTel Collector (4318) required for E2E",
)
def test_e2e_simulator_otel_collector_and_historical_replay() -> None:
    """E2E: checkout->payment OTel traces to Collector + OTLP & Replay through NATS JetStream."""
    suffix = uuid.uuid4().hex[:6]
    settings = Settings(
        app_env="test",
        nats_enabled=True,
        nats_url="nats://127.0.0.1:4222",
        ingestion_api_key="e2e-key",
        require_ingestion_auth=True,
    )

    pay_app = create_payment_app(otlp_traces_url="http://127.0.0.1:4318/v1/traces")
    pay_transport = httpx.ASGITransport(app=pay_app)

    async def _run_e2e() -> None:
        # 1. Live simulator sends traces to OTel Collector on 4318
        async with httpx.AsyncClient(transport=pay_transport, base_url="http://payment") as pay_cli:
            chk_app = create_checkout_app(
                http_client=pay_cli,
                otlp_traces_url="http://127.0.0.1:4318/v1/traces",
            )
            chk_transport = httpx.ASGITransport(app=chk_app)
            async with httpx.AsyncClient(transport=chk_transport, base_url="http://checkout") as cli:
                r = await cli.post("/checkout", json={"order_id": f"e2e-{suffix}", "amount": 49.5})
                assert r.status_code == 200
        pay_app.state.tracer_provider.force_flush()
        chk_app.state.tracer_provider.force_flush()

        # 2. Historical replay of real RCAEval RE2 logs -> NATS JetStream -> DurableConsumer
        app = create_app(settings)
        service = app.state.telemetry_service
        await service.startup()
        try:
            assert service.nats_manager is not None
            start_seq = (
                int((await service.nats_manager.jetstream.stream_info(settings.nats_stream_name)).state.last_seq) + 1
            )
            engine = HistoricalReplayEngine(
                registry=service.replay_engine.registry,
                pipeline=service.pipeline,
                max_rate_rps=500.0,
            )
            # Use re2ss_carts_cpu_1 logs so Nats-Msg-Id doesn't collide with re2ob benchmark within 120s
            replay_res = await engine.run_blocking(
                ReplayStartRequest(
                    dataset_id="rcaeval_re2",
                    modality="logs",
                    case_id="re2ss_carts_cpu_1",
                    limit=20,
                    batch_size=10,
                    rate_limit_rps=500.0,
                )
            )
            assert replay_res.status == "completed"
            assert replay_res.records_published + replay_res.records_duplicated == 20

            consumed_ids: list[str] = []

            async def _sink(env: TelemetryEnvelope) -> None:
                if env.replay_run_id == replay_res.replay_run_id:
                    consumed_ids.append(env.event_id)

            consumer = DurableTelemetryConsumer(
                service.nats_manager,
                _sink,
                durable_name=f"e2e-replay-{suffix}",
                filter_subject="telemetry.logs",
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
            )
            while len(consumed_ids) < replay_res.records_published:
                handled = await consumer.process_once(batch_size=30, timeout_s=1.0)
                if handled == 0:
                    break
            await consumer.close()
            assert len(consumed_ids) == replay_res.records_published
        finally:
            await service.shutdown()

    asyncio.run(_run_e2e())
