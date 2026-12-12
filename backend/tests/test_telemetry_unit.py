"""Unit tests for Phase 02 telemetry ingestion, enrichment, replay, and simulated services."""

import asyncio
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from app.config.settings import Settings
from app.data.schemas.log_event import CanonicalLogEvent
from app.main import create_app
from app.telemetry.collectors.otel_runtime import inspect_collector_config
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.enrichment.enricher import DeterministicEventEnricher, sanitize_label
from app.telemetry.messaging.circuit_breaker import CircuitBreaker, CircuitOpenError, retry_async
from app.telemetry.publishers.event_publisher import BackpressureError, InMemoryEventPublisher
from app.telemetry.replay.cli import build_parser
from app.telemetry.schemas.envelope import TelemetryEnvelope
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.services.checkout_service import create_checkout_app  # noqa: E402
from simulator.services.payment_service import create_payment_app  # noqa: E402


def _make_settings(tmp_path: Path, **overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "app_env": "test",
        "nats_enabled": False,
        "ingestion_api_key": "test-secret-key",
        "require_ingestion_auth": True,
        "peripherals_dir": tmp_path / "peripherals",
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def test_envelope_enrichment_and_idempotency() -> None:
    """Enricher preserves source trace/message fields without fabricating missing IDs."""
    enricher = DeterministicEventEnricher(environment="test")
    ev = CanonicalLogEvent(
        event_id="ev-1",
        timestamp=datetime(2025, 1, 1, 0, 0, 0, tzinfo=UTC),
        source_dataset="loghub_hdfs",
        source_file="HDFS.log",
        source_record_id="1",
        message="Receiving block",
        normalized_message="Receiving block",
    )
    env = enricher.enrich(ev, source_type="historical_replay", source="loghub_hdfs", correlation_id="r1")
    assert isinstance(env, TelemetryEnvelope)
    assert env.event_type == "log"
    assert env.payload["trace_id"] is None
    assert env.payload["attributes"]["_sentinelops"]["environment"] == "test"
    assert sanitize_label("Bad Label!@#") == "bad_label___"

    store = BoundedIdempotencyStore(max_size=2)
    assert store.mark_processed("a") is True
    assert store.mark_processed("a") is False
    assert store.mark_processed("b") is True
    assert store.mark_processed("c") is True
    assert store.seen("a") is False


def test_ingestion_endpoints_auth_dedup_quarantine_and_otlp(tmp_path: Path) -> None:
    """FastAPI ingestion handles auth, batch validation, dedup, quarantine, and OTLP JSON."""
    app = create_app(_make_settings(tmp_path))
    headers = {"X-API-Key": "test-secret-key"}

    with TestClient(app) as client:
        assert client.get("/api/v1/ingestion/health").status_code == 200
        assert client.post("/api/v1/ingest/logs", json={"source": "s", "events": []}).status_code == 401

        bad_key = {"X-API-Key": "wrong"}
        assert (
            client.post(
                "/api/v1/ingest/logs",
                headers=bad_key,
                json={"source": "s", "events": [{"timestamp": 1705353846, "message": "hi"}]},
            ).status_code
            == 401
        )

        # Valid + invalid log batch -> partial + quarantine
        log_resp = client.post(
            "/api/v1/ingest/logs",
            headers=headers,
            json={
                "source": "checkout-service",
                "correlation_id": "corr-1",
                "events": [
                    {
                        "timestamp": "2025-01-01T00:00:00Z",
                        "source_service": "checkout-service",
                        "severity": "INFO",
                        "message": "order placed",
                        "source_record_id": "row-1",
                    },
                    {
                        "timestamp": "invalid-ts",
                        "source_service": "checkout-service",
                        "message": "bad ts",
                        "source_record_id": "row-2",
                    },
                ],
            },
        )
        assert log_resp.status_code == 202
        body = log_resp.json()
        assert body["status"] == "partial"
        assert body["accepted_count"] == 1
        assert body["quarantined_count"] == 1

        # Duplicate submission -> duplicate_count == 1
        dup_resp = client.post(
            "/api/v1/ingest/logs",
            headers=headers,
            json={
                "source": "checkout-service",
                "correlation_id": "corr-1",
                "events": [
                    {
                        "timestamp": "2025-01-01T00:00:00Z",
                        "source_service": "checkout-service",
                        "severity": "INFO",
                        "message": "order placed",
                        "source_record_id": "row-1",
                    }
                ],
            },
        )
        assert dup_resp.json()["duplicate_count"] == 1

        # Metrics + Traces
        m_resp = client.post(
            "/api/v1/ingest/metrics",
            headers=headers,
            json={
                "source": "checkout-service",
                "events": [{"timestamp": 1705353846, "metric_name": "cpu", "metric_value": 0.42}],
            },
        )
        assert m_resp.status_code == 202 and m_resp.json()["accepted_count"] == 1

        t_resp = client.post(
            "/api/v1/ingest/traces",
            headers=headers,
            json={
                "source": "checkout-service",
                "events": [
                    {
                        "trace_id": "0" * 32,
                        "span_id": "1" * 16,
                        "timestamp": 1705353846,
                        "duration": 15.5,
                    }
                ],
            },
        )
        assert t_resp.status_code == 202 and t_resp.json()["accepted_count"] == 1

        # OTLP HTTP JSON ingestion
        otlp_logs = client.post(
            "/api/v1/ingest/otlp/logs",
            headers=headers,
            json={
                "resourceLogs": [
                    {
                        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "pay"}}]},
                        "scopeLogs": [
                            {
                                "logRecords": [
                                    {
                                        "timeUnixNano": "1705353846000000000",
                                        "severityText": "INFO",
                                        "body": {"stringValue": "otlp log"},
                                    }
                                ]
                            }
                        ],
                    }
                ]
            },
        )
        assert otlp_logs.status_code == 202 and otlp_logs.json()["accepted_count"] == 1

        stats = client.get("/api/v1/ingestion/statistics", headers=headers)
        assert stats.status_code == 200
        assert stats.json()["published_events"] == 4
        assert stats.json()["quarantined_events"] == 1

        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "sentinelops_ingestion_events_total" in prom.text


def test_rate_limit_payload_limit_and_backpressure(tmp_path: Path) -> None:
    """Rate limiter (429), payload limit (413), and bounded buffer backpressure (503) trigger."""
    app = create_app(
        _make_settings(
            tmp_path,
            ingestion_rate_limit_rpm=2,
            ingestion_max_payload_bytes=1200,
            in_memory_buffer_limit=100,
        )
    )
    headers = {"X-API-Key": "test-secret-key"}
    payload = {"source": "s", "events": [{"timestamp": 1705353846, "message": "ok"}]}

    with TestClient(app) as client:
        assert client.post("/api/v1/ingest/logs", headers=headers, json=payload).status_code == 202
        assert client.post("/api/v1/ingest/logs", headers=headers, json=payload).status_code == 202
        assert client.post("/api/v1/ingest/logs", headers=headers, json=payload).status_code == 429

        big = {"source": "s", "events": [{"timestamp": 1705353846, "message": "x" * 2000}]}
        assert client.post("/api/v1/ingest/logs", headers=headers, json=big).status_code == 413

    async def _check_bp() -> None:
        pub = InMemoryEventPublisher(max_buffer_size=1)
        env1 = TelemetryEnvelope(
            event_id="1",
            event_type="log",
            occurred_at=datetime.now(UTC),
            ingested_at=datetime.now(UTC),
            source="s",
            correlation_id="c",
            payload={},
        )
        env2 = env1.model_copy(update={"event_id": "2"})
        assert await pub.publish(env1) is True
        with pytest.raises(BackpressureError):
            await pub.publish(env2)

    asyncio.run(_check_bp())


def test_circuit_breaker_and_retry() -> None:
    """Circuit breaker opens after threshold and retry_async bounds attempts."""
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout_s=60.0)
    assert cb.allow_request() is True
    cb.record_failure()
    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    attempts = 0

    async def _flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            raise TimeoutError("transient")
        return "ok"

    assert asyncio.run(retry_async(_flaky, max_attempts=3, base_delay_s=0.001)) == "ok"
    assert attempts == 2
    assert CircuitOpenError.__name__ == "CircuitOpenError"


def test_replay_engine_controls_and_cli_parser(tmp_path: Path) -> None:
    """Replay API streams fixture records through IngestionPipeline and supports stop/CLI."""
    periph = tmp_path / "peripherals" / "loghub"
    periph.mkdir(parents=True)
    with zipfile.ZipFile(periph / "BGL.zip", "w") as zf:
        lines = "\n".join(
            f"- {1117838570 + i} 2005.06.03 R02 2005-06-03-15.42.50.363779 R02 RAS KERNEL INFO msg {i}"
            for i in range(10)
        )
        zf.writestr("BGL.log", lines)

    app = create_app(_make_settings(tmp_path))
    headers = {"X-API-Key": "test-secret-key"}
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/replay/start",
            headers=headers,
            json={"dataset_id": "loghub_bgl", "modality": "logs", "limit": 5, "rate_limit_rps": 500},
        )
        assert resp.status_code == 202
        run_id = resp.json()["replay_run_id"]
        stop_resp = client.post(f"/api/v1/replay/{run_id}/stop", headers=headers)
        assert stop_resp.status_code == 200

    parsed = build_parser().parse_args(["replay", "--dataset", "rcaeval_re2", "--modality", "logs", "--limit", "50"])
    assert parsed.dataset == "rcaeval_re2" and parsed.limit == 50


def test_simulated_checkout_and_payment_distributed_traces() -> None:
    """Checkout -> Payment emits connected W3C trace spans, Prometheus metrics, and error logs."""
    exporter = InMemorySpanExporter()
    pay_app = create_payment_app(span_exporter=exporter)
    transport = httpx.ASGITransport(app=pay_app)

    async def _run() -> None:
        async with httpx.AsyncClient(transport=transport, base_url="http://payment") as pay_client:
            chk_app = create_checkout_app(http_client=pay_client, span_exporter=exporter)
            chk_transport = httpx.ASGITransport(app=chk_app)
            async with httpx.AsyncClient(transport=chk_transport, base_url="http://checkout") as cli:
                ok = await cli.post("/checkout", json={"order_id": "ord-1", "amount": 25.0})
                assert ok.status_code == 200
                err = await cli.post(
                    "/checkout",
                    json={"order_id": "ord-2", "amount": 10.0, "simulate_payment_error": True},
                )
                assert err.status_code == 502
                m_resp = await cli.get("/metrics")
                assert "service_http_requests_total" in m_resp.text
        pay_app.state.tracer_provider.force_flush()
        chk_app.state.tracer_provider.force_flush()

    asyncio.run(_run())
    spans = exporter.get_finished_spans()
    assert len(spans) >= 4
    trace_ids = {s.context.trace_id for s in spans}
    assert len(trace_ids) == 2  # Two requests, each connecting checkout -> payment under one trace_id


def test_otel_collector_config_structure() -> None:
    """OTel Collector YAML declares separate logs, metrics, and traces pipelines."""
    cfg_path = REPO_ROOT / "infrastructure" / "otel" / "otel-collector-config.yaml"
    info = inspect_collector_config(cfg_path)
    assert set(["logs", "metrics", "traces"]).issubset(info["pipelines"])
    assert "health_check" in info["extensions"]
    assert "memory_limiter" in info["processors"]
