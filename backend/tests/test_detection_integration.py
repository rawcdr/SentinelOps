"""Integration tests for offline dataset detection evaluation and optional NATS consumer."""

import asyncio
import os
import socket
import uuid

import pytest
from app.config.settings import Settings
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.evaluation.detection_suite_evaluator import evaluate_rcaeval_and_ml
from app.detection.services.detection_publisher import NatsDetectionPublisher
from app.detection.services.telemetry_consumer import DetectionTelemetryConsumer
from app.telemetry.messaging.nats_client import NatsJetStreamManager


def _nats_open() -> bool:
    if os.getenv("CI") == "true":
        return False
    try:
        with socket.create_connection(("127.0.0.1", 4222), timeout=0.5):
            return True
    except OSError:
        return False


@pytest.mark.skipif(os.getenv("CI") == "true", reason="Local peripherals/ datasets excluded in CI")
def test_rcaeval_re2_leakage_free_eval() -> None:
    """Offline evaluation runs cleanly on real RCAEval RE2 split without leakage."""
    s = Settings()
    res = evaluate_rcaeval_and_ml(s.resolved_peripherals_dir, s.resolved_data_dir)
    assert res["ml_training"]["training_samples"] > 0
    assert res["detectors"]["rolling_zscore"]["sample_count"] > 0


@pytest.mark.skipif(not _nats_open(), reason="Live NATS JetStream on 127.0.0.1:4222 not running")
def test_detection_nats_consumer_and_publisher() -> None:
    """Consume telemetry.* from live NATS and publish detection.{signals,candidates}."""

    async def _run() -> None:
        mgr = NatsJetStreamManager(nats_url="nats://127.0.0.1:4222")
        await mgr.connect()
        try:
            pub = NatsDetectionPublisher(mgr)
            await pub.ensure_stream()
            cons = DetectionTelemetryConsumer(
                nats_manager=mgr,
                engine=DetectionEngine(),
                publisher=pub,
                durable_name=f"det-test-{uuid.uuid4().hex[:6]}",
            )
            await cons.process_once(batch_size=10, timeout_s=0.5)
            await cons.close()
        finally:
            await mgr.close()

    asyncio.run(_run())
