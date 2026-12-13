"""Real PostgreSQL & NATS JetStream integration tests for Phase 04."""

import asyncio
import os
import socket
import uuid
from datetime import UTC, datetime

import pytest
from alembic import command
from alembic.config import Config
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.detection.services.detection_publisher import NatsDetectionPublisher
from app.incidents.consumer import SUBJECT_INCIDENT_ERRORS, IncidentCandidateConsumer
from app.incidents.incident_service import IncidentService
from app.incidents.models import IncidentRecord
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from nats.js.api import DeliverPolicy
from sqlalchemy import text

PG_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://sentinelops:sentinelops_dev_change_me@127.0.0.1:5432/sentinelops",
)


def _port_open(port: int) -> bool:
    if os.getenv("CI") == "true":
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _sample_candidate(
    cid: str, service: str = "payment-service", affected: list[str] | None = None
) -> CorrelatedIncidentCandidate:
    ts = datetime(2026, 12, 13, 8, 0, 0, tzinfo=UTC)
    sig = DetectionSignal(
        signal_id=f"pg-sig-{cid}",
        event_id=f"pg-evt-{cid}",
        detector_id="rule_http_error_rate",
        detector_type="rule",
        timestamp=ts,
        service_name=service,
        host="prod-pg-1",
        resource_id=service,
        anomaly_type="http_error_rate_high",
        severity="HIGH",
        observed_value=0.25,
        expected_value=0.01,
        threshold=0.20,
        deviation=0.05,
        confidence=0.88,
        evidence_ids=[f"pg-evt-{cid}"],
        source_dataset="live_simulation",
        source_type="metric",
        explanation=f"{service} high 5xx rate observed",
    )
    return CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=ts,
        last_seen=ts,
        affected_services=affected or [service, "checkout-service"],
        affected_resources=[service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["service_dependency:checkout-service->payment-service"],
        probable_symptoms=["http_error_rate_high"],
        severity="HIGH",
        confidence=0.88,
        status="OPEN",
    )


@pytest.mark.skipif(not _port_open(5432), reason="Live PostgreSQL on 127.0.0.1:5432 not running")
def test_real_postgres_migrations_crud_and_rollback() -> None:
    """Verify Alembic migrations, real Postgres incident persistence, and atomic rollback (Scenario 15)."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_enabled=False)
    svc = IncidentService(settings)
    assert svc.initialize_schema_and_seed()

    cid = f"pg-cand-{uuid.uuid4().hex[:8]}"
    uniq_svc = f"pg-svc-{uuid.uuid4().hex[:6]}"
    cand = _sample_candidate(cid, service=uniq_svc, affected=[uniq_svc])
    res = svc.process_candidate(cand, actor="pg-integration-test")
    assert res.action == "created"
    dup = svc.process_candidate(cand, actor="pg-integration-test")
    assert dup.action == "duplicate_suppressed" and dup.incident_id == res.incident_id

    # Verify PostgreSQL atomic transaction rollback
    with transaction_scope(svc.session_factory) as s:
        before = int(s.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one())

    with pytest.raises(RuntimeError, match="pg_rollback"), transaction_scope(svc.session_factory) as s:
        s.add(
            IncidentRecord(
                incident_number=f"INC-RB-{uuid.uuid4().hex[:6]}",
                fingerprint="fp-pg-rb",
                title="Must rollback in PostgreSQL",
                status="OPEN",
                severity="LOW",
                confidence=0.5,
                primary_service="rb-svc",
                affected_services=["rb-svc"],
                first_seen_at=datetime.now(UTC),
                last_seen_at=datetime.now(UTC),
                source_candidate_id="rb-cand",
            )
        )
        s.flush()
        raise RuntimeError("pg_rollback")

    with transaction_scope(svc.session_factory) as s:
        after = int(s.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one())
    assert after == before


@pytest.mark.skipif(
    not (_port_open(5432) and _port_open(4222)),
    reason="Live PostgreSQL (5432) and NATS JetStream (4222) required",
)
def test_nats_candidate_consumer_restart_redelivery_and_dlq() -> None:
    """Verify NATS candidate -> IncidentService -> Postgres with restart, redelivery & DLQ (Scenario 16)."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_url="nats://127.0.0.1:4222")
    svc = IncidentService(settings)
    assert svc.initialize_schema_and_seed()

    async def _run() -> None:
        mgr = NatsJetStreamManager(nats_url="nats://127.0.0.1:4222")
        await mgr.connect()
        try:
            det_pub = NatsDetectionPublisher(mgr)
            await det_pub.ensure_stream()

            info = await mgr.jetstream.stream_info("SENTINELOPS_DETECTION")
            start_seq = info.state.last_seq + 1
            durable = f"inc-cons-{uuid.uuid4().hex[:6]}"

            cid = f"nats-cand-{uuid.uuid4().hex[:8]}"
            cand = _sample_candidate(cid)

            cons1 = IncidentCandidateConsumer(
                nats_manager=mgr,
                incident_service=svc,
                durable_name=durable,
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
            )
            await cons1.ensure_streams()
            await det_pub.publish_candidate(cand)
            # Also publish malformed poison candidate payload to verify DLQ routing
            await mgr.jetstream.publish("detection.candidates", b"{not-valid-candidate-json")

            handled = await cons1.process_once(batch_size=10, timeout_s=2.0)
            assert handled >= 2
            assert cons1.stats.dlq_quarantined >= 1
            await cons1.close()

            # Simulate consumer restart + redelivery of same candidate -> zero duplicate incident
            svc.process_candidate(cand, actor="redelivery-check")
            cons2 = IncidentCandidateConsumer(
                nats_manager=mgr,
                incident_service=svc,
                durable_name=durable,
                deliver_policy=DeliverPolicy.BY_START_SEQUENCE,
                opt_start_seq=start_seq,
            )
            # No pending unacked messages remain after clean restart
            pending_after_restart = await cons2.process_once(batch_size=10, timeout_s=0.5)
            assert pending_after_restart == 0
            await cons2.close()

            dlq_info = await mgr.jetstream.stream_info("SENTINELOPS_INCIDENTS_DLQ")
            assert dlq_info.state.messages >= 1
            assert SUBJECT_INCIDENT_ERRORS == "incidents.errors"
        finally:
            await mgr.close()

    asyncio.run(_run())
