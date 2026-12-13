"""Live PostgreSQL 16 & NATS JetStream Integration Tests for Phase 07 Recovery & Hardening."""

import os
import socket
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.config import Config
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.consumer import IncidentCandidateConsumer
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.recovery.models import RecoveryVerificationRecord
from app.recovery.publisher import SUBJECT_RECOVERY_EVENTS, RecoveryEventPublisher
from app.recovery.schemas import (
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    ServiceHealthSnapshot,
    VerificationWindowConfig,
)
from app.recovery.service import RecoveryVerificationService
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
)
from app.remediation.service import RemediationService
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.schemas.envelope import TelemetryEnvelope
from sqlalchemy import text

PG_URL = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://sentinelops:sentinelops_dev_change_me@127.0.0.1:5432/sentinelops",
)
NATS_URL = os.getenv("NATS_URL", "nats://127.0.0.1:4222")


def _port_open(port: int) -> bool:
    if os.getenv("CI") == "true":
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


@pytest.mark.skipif(not _port_open(5432), reason="Live PostgreSQL on 127.0.0.1:5432 not running")
def test_postgres_recovery_migrations_lifecycle_and_tx_rollback() -> None:
    """Scenarios 1, 5, 13, 19: verify Alembic 0004, real PG persistence, resolution, and tx rollback."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_enabled=False)
    inc_svc = IncidentService(settings)
    assert inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)
    rec_svc = RecoveryVerificationService(settings, incident_service=inc_svc)

    tag = uuid.uuid4().hex[:6]
    t0 = datetime(2026, 12, 13, 16, 15, 0, tzinfo=UTC)
    svc_name = f"pg7-svc-{tag}"
    sig = DetectionSignal(
        signal_id=f"pg7-sig-{tag}",
        event_id=f"pg7-evt-{tag}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0,
        service_name=svc_name,
        host="pg7-node",
        resource_id=svc_name,
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=95.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=15.0,
        confidence=0.91,
        evidence_ids=[f"pg7-evt-{tag}"],
        source_dataset="pg_recovery_integration",
        source_type="metric",
        explanation=f"{svc_name} CPU saturated; restart_service",
    )
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"pg7-cand-{tag}",
        first_seen=t0,
        last_seen=t0,
        affected_services=[svc_name],
        affected_resources=[svc_name],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.91,
    )
    inc_id = inc_svc.process_candidate(cand, actor="pg7-test").incident_id
    inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    inv_svc.execute_investigation_sync(inv.id)
    plan = rem_svc.create_plan_from_investigation(
        FromInvestigationRequest(investigation_id=inv.id, proposed_action="restart_service")
    )
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="op:pg7"))
    rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:pg7", reason="Approved pg7"))
    exec_res = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="exec:pg7"))

    healthy_envs = []
    for i in range(4):
        ts = t0 + timedelta(seconds=30 * i)
        healthy_envs.append(
            TelemetryEnvelope(
                event_id=f"pg7-m-cpu-{tag}-{i}",
                event_type="metric",
                occurred_at=ts,
                ingested_at=ts,
                source="pg7",
                correlation_id=tag,
                payload={"metric_name": "cpu_utilization", "metric_value": 28.0 - i, "service_name": svc_name},
            )
        )
        healthy_envs.append(
            TelemetryEnvelope(
                event_id=f"pg7-m-lat-{tag}-{i}",
                event_type="metric",
                occurred_at=ts,
                ingested_at=ts,
                source="pg7",
                correlation_id=tag,
                payload={"metric_name": "api_latency_ms", "metric_value": 110.0, "service_name": svc_name},
            )
        )

    ver = rec_svc.verify_recovery(
        RecoveryVerificationCreate(
            incident_id=inc_id,
            remediation_id=plan.id,
            execution_id=exec_res.id,
            affected_services=[svc_name],
            window_config=VerificationWindowConfig(min_samples=3, min_sustained_seconds=60.0),
            telemetry=RecoveryTelemetryBundle(
                service_health=[ServiceHealthSnapshot(service_name=svc_name, availability_ratio=0.999)],
                envelopes=healthy_envs,
            ),
            created_by="verifier:pg7",
        )
    )
    assert ver.status == "RECOVERED"
    assert inc_svc.get_incident_detail(inc_id).status == "RESOLVED"

    # PostgreSQL transaction rollback safety
    with transaction_scope(inc_svc.session_factory) as s:
        before_cnt = int(s.execute(text("SELECT COUNT(*) FROM recovery_verifications")).scalar_one())
    try:
        with transaction_scope(inc_svc.session_factory) as s:
            s.add(
                RecoveryVerificationRecord(
                    idempotency_key=f"pg7-rb-{tag}",
                    incident_id=inc_id,
                    affected_services=[svc_name],
                    status="PENDING",
                    decision_reason="Force PG rollback",
                )
            )
            s.flush()
            raise RuntimeError("pg7_force_rb")
    except RuntimeError:
        pass
    with transaction_scope(inc_svc.session_factory) as s:
        after_cnt = int(s.execute(text("SELECT COUNT(*) FROM recovery_verifications")).scalar_one())
    assert before_cnt == after_cnt
    rem_svc.shutdown()


@pytest.mark.skipif(not (_port_open(4222) and _port_open(5432)), reason="Live NATS 4222 or PG 5432 not running")
async def test_nats_reconnect_and_consumer_restart_recovery() -> None:
    """Scenarios 17 & 18: verify NATS reconnect recovery and consumer restart preservation."""
    mgr = NatsJetStreamManager(nats_url=NATS_URL, connect_timeout_s=2.0)
    pub = RecoveryEventPublisher(nats_manager=mgr, stream_name="SENTINELOPS_RECOVERY")
    tag = uuid.uuid4().hex[:6]
    try:
        await mgr.connect()
        assert mgr.is_connected
        assert await pub.publish_recovery_event(
            verification_id=f"nats7-{tag}-1",
            incident_id=f"inc7-{tag}",
            status="RECOVERED",
            reason="Initial event before disconnect",
            payload={"ok": True},
        )
        # Simulate connection drop -> verify transparent reconnect on next publish
        await mgr.close()
        assert not mgr.is_connected
        assert await pub.publish_recovery_event(
            verification_id=f"nats7-{tag}-2",
            incident_id=f"inc7-{tag}",
            status="NOT_RECOVERED",
            reason="Recovered after NATS reconnect",
            payload={"ok": False},
        )
        assert mgr.is_connected and pub.stats.reconnects >= 1

        sub = await mgr.jetstream.pull_subscribe(SUBJECT_RECOVERY_EVENTS, durable=f"rec-probe-{tag}")
        msgs = await sub.fetch(batch=5, timeout=1.0)
        assert len(msgs) >= 1
        for m in msgs:
            await m.ack()

        # Verify IncidentCandidateConsumer restart continues cleanly against existing stream
        settings = Settings(app_env="test", database_url=PG_URL, nats_url=NATS_URL, nats_enabled=True)
        inc_svc = IncidentService(settings)
        cons = IncidentCandidateConsumer(
            nats_manager=mgr,
            incident_service=inc_svc,
            durable_name=f"cons7-{tag}",
        )
        await cons.ensure_streams()
        await cons.process_once(batch_size=1, timeout_s=0.3)
    finally:
        await mgr.close()
