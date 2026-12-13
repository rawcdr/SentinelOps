"""Real PostgreSQL Checkpointing & Real Ollama (llama3.2:3b) Integration Tests for Phase 05."""

import os
import socket
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.config import Config
from app.config.settings import Settings
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM, SharedOllamaClient
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService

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


def _ollama_ready() -> bool:
    if os.getenv("CI") == "true":
        return False
    return SharedOllamaClient().is_available(timeout_s=1.5)


def _create_pg_incident(inc_svc: IncidentService) -> str:
    tag = uuid.uuid4().hex[:6]
    t0 = datetime(2026, 12, 13, 10, 30, 0, tzinfo=UTC)
    sigs = [
        DetectionSignal(
            signal_id=f"pg-inv-sig-m-{tag}",
            event_id=f"pg-inv-evt-m-{tag}",
            detector_id="rule_db_saturation",
            detector_type="rule",
            timestamp=t0,
            service_name=f"db-{tag}",
            host="pg-node-1",
            resource_id=f"db-{tag}",
            anomaly_type="db_connection_saturation",
            severity="CRITICAL",
            observed_value=0.97,
            expected_value=0.30,
            threshold=0.95,
            deviation=0.02,
            confidence=0.90,
            evidence_ids=[f"pg-inv-evt-m-{tag}"],
            source_dataset="pg_integration",
            source_type="metric",
            explanation=f"db-{tag} pool saturated at 97%",
        ),
        DetectionSignal(
            signal_id=f"pg-inv-sig-l-{tag}",
            event_id=f"pg-inv-evt-l-{tag}",
            detector_id="log_pattern",
            detector_type="log",
            timestamp=t0 + timedelta(seconds=1),
            service_name=f"pay-{tag}",
            host="app-node-1",
            resource_id=f"pay-{tag}",
            anomaly_type="log_error_burst",
            severity="HIGH",
            observed_value=10.0,
            expected_value=0.2,
            threshold=5.0,
            deviation=5.0,
            confidence=0.85,
            evidence_ids=[f"pg-inv-evt-l-{tag}"],
            source_dataset="pg_integration",
            source_type="log",
            explanation=f"pay-{tag} database connection timeout exceptions",
        ),
    ]
    cand = CorrelatedIncidentCandidate(
        candidate_id=f"pg-inv-cand-{tag}",
        first_seen=t0,
        last_seen=t0 + timedelta(seconds=1),
        affected_services=[f"pay-{tag}", f"db-{tag}"],
        affected_resources=[f"pay-{tag}", f"db-{tag}"],
        detection_signals=sigs,
        related_event_ids=[s.event_id for s in sigs],
        correlation_reasons=["shared_incident_window"],
        probable_symptoms=["db_connection_saturation", "log_error_burst"],
        severity="CRITICAL",
        confidence=0.88,
        status="OPEN",
    )
    return inc_svc.process_candidate(cand, actor="phase05-pg-test").incident_id


@pytest.mark.skipif(not _port_open(5432), reason="Live PostgreSQL on 127.0.0.1:5432 not running")
def test_postgres_langgraph_checkpointing_and_resume() -> None:
    """Verify PostgreSQL 16 LangGraph checkpoints persist and resume across service instances."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_enabled=False)
    inc_svc = IncidentService(settings)
    assert inc_svc.initialize_schema_and_seed()
    inc_id = _create_pg_incident(inc_svc)

    # Simulate initial Ollama failure persisted into PostgreSQL checkpoints
    inv_svc_1 = InvestigationService(
        settings, incident_service=inc_svc, llm=MockInvestigationLLM(simulate_ollama_unavailable=True)
    )
    s1 = inv_svc_1.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    d1 = inv_svc_1.execute_investigation_sync(s1.id)
    assert d1.status == "FAILED"
    assert inv_svc_1.checkpointer.count_checkpoints(d1.thread_id) >= 2

    # Fresh InvestigationService instance resumes cleanly from Postgres checkpoint
    inv_svc_2 = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    d2 = inv_svc_2.execute_investigation_sync(s1.id, resume_from_checkpoint=True)
    assert d2.status == "ACCEPTED"
    assert d2.final_report is not None and d2.selected_root_cause is not None


@pytest.mark.skipif(
    not (_port_open(5432) and _ollama_ready()),
    reason="Live PostgreSQL (5432) and Ollama llama3.2:3b (11434) required",
)
def test_real_ollama_llama32_3b_investigation() -> None:
    """End-to-end Phase 05 investigation powered by live local Ollama llama3.2:3b."""
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PG_URL)
    command.upgrade(cfg, "head")

    settings = Settings(app_env="test", database_url=PG_URL, nats_enabled=False, ollama_timeout_s=45.0)
    inc_svc = IncidentService(settings)
    assert inc_svc.initialize_schema_and_seed()
    inc_id = _create_pg_incident(inc_svc)

    shared_ollama = SharedOllamaClient(base_url=settings.ollama_base_url, model_name=settings.ollama_model)
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=shared_ollama)
    summary = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    detail = inv_svc.execute_investigation_sync(summary.id)

    assert detail.status in {"ACCEPTED", "INCONCLUSIVE"}
    assert detail.final_report is not None
    execs = inv_svc.get_agent_executions(detail.id)
    assert any(e.model_used == "llama3.2:3b" and e.status == "SUCCESS" for e in execs)
