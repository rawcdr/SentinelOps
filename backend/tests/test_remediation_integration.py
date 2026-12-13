"""Real PostgreSQL 16 Integration Tests for Phase 06 Remediation & Governance."""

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
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.remediation.models import RemediationPlanRecord
from app.remediation.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestInput,
    ExecutionRequestInput,
    FromInvestigationRequest,
    RollbackRequestInput,
)
from app.remediation.service import RemediationService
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


@pytest.mark.skipif(not _port_open(5432), reason="Live PostgreSQL on 127.0.0.1:5432 not running")
def test_postgres_remediation_end_to_end_rollback_and_tx_safety() -> None:
    """Verify Alembic 0003, Postgres persistence, approval, execution, rollback, and DB tx rollback (Scenario 21)."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_enabled=False)
    inc_svc = IncidentService(settings)
    assert inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    rem_svc = RemediationService(settings, incident_service=inc_svc)

    tag = uuid.uuid4().hex[:6]
    t0 = datetime(2026, 12, 13, 12, 30, 0, tzinfo=UTC)
    sig = DetectionSignal(
        signal_id=f"pg-rem-sig-{tag}",
        event_id=f"pg-rem-evt-{tag}",
        detector_id="rule_cpu_sustained",
        detector_type="rule",
        timestamp=t0,
        service_name=f"svc-{tag}",
        host="pg-node",
        resource_id=f"svc-{tag}",
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=93.0,
        expected_value=25.0,
        threshold=80.0,
        deviation=13.0,
        confidence=0.88,
        evidence_ids=[f"pg-rem-evt-{tag}"],
        source_dataset="pg_integration",
        source_type="metric",
        explanation=f"svc-{tag} CPU saturated; scale replicas",
    )
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"pg-rem-cand-{tag}",
        first_seen=t0,
        last_seen=t0,
        affected_services=[f"svc-{tag}"],
        affected_resources=[f"svc-{tag}"],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu_sustained"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.88,
    )
    inc_id = inc_svc.process_candidate(cand, actor="pg-rem-test").incident_id
    inv_sum = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    inv_svc.execute_investigation_sync(inv_sum.id)

    plan = rem_svc.create_plan_from_investigation(FromInvestigationRequest(investigation_id=inv_sum.id))
    rem_svc.request_approval(plan.id, ApprovalRequestInput(requested_by="op:pg"))
    rem_svc.approve_plan(plan.id, ApprovalDecisionInput(reviewed_by="lead:pg", reason="Approved on PG16"))
    ex = rem_svc.execute_plan(plan.id, ExecutionRequestInput(executed_by="op:pg", idempotency_key=f"pg-idem-{tag}"))
    assert ex.status == "EXECUTED" and ex.verified_outcome

    rb = rem_svc.rollback_plan(plan.id, RollbackRequestInput(triggered_by="op:pg", reason="Verify PG16 rollback"))
    assert rb.status == "COMPLETED" and rb.verified

    # Verify PostgreSQL atomic transaction rollback
    with transaction_scope(inc_svc.session_factory) as s:
        before = int(s.execute(text("SELECT COUNT(*) FROM remediation_plans")).scalar_one())

    with pytest.raises(RuntimeError, match="pg_rem_rollback"), transaction_scope(inc_svc.session_factory) as s:
        s.add(
            RemediationPlanRecord(
                plan_version=1,
                plan_hash="rbhash",
                incident_id=inc_id,
                proposed_action="restart_service",
                target_service=f"svc-{tag}",
                rationale="Should rollback cleanly",
                risk_level="MEDIUM",
                expires_at=t0,
            )
        )
        s.flush()
        raise RuntimeError("pg_rem_rollback")

    with transaction_scope(inc_svc.session_factory) as s:
        after = int(s.execute(text("SELECT COUNT(*) FROM remediation_plans")).scalar_one())
    assert after == before
