"""Deterministic unit and REST API tests for Phase 05 LangGraph Investigations (mock LLM)."""

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.config.settings import Settings
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from fastapi.testclient import TestClient


def _sqlite_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "phase05_unit.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
        nats_enabled=False,
        ingestion_api_key="phase05-key",
        require_ingestion_auth=True,
        investigation_max_retries=2,
        investigation_max_critic_loops=1,
    )


def _seed_multimodal_incident(inc_svc: IncidentService, *, cid: str = "cand-p05-1") -> str:
    t0 = datetime(2026, 12, 13, 10, 0, 0, tzinfo=UTC)
    sigs = [
        DetectionSignal(
            signal_id=f"sig-m-{cid}",
            event_id=f"evt-m-{cid}",
            detector_id="rule_db_saturation",
            detector_type="rule",
            timestamp=t0,
            service_name="postgres-db",
            host="db-1",
            resource_id="postgres-db",
            anomaly_type="db_connection_saturation",
            severity="CRITICAL",
            observed_value=0.98,
            expected_value=0.35,
            threshold=0.95,
            deviation=0.03,
            confidence=0.90,
            evidence_ids=[f"evt-m-{cid}"],
            source_dataset="live_simulation",
            source_type="metric",
            explanation="postgres-db connection pool utilization saturated at 98%",
        ),
        DetectionSignal(
            signal_id=f"sig-l-{cid}",
            event_id=f"evt-l-{cid}",
            detector_id="log_pattern",
            detector_type="log",
            timestamp=t0 + timedelta(seconds=2),
            service_name="payment-service",
            host="app-2",
            resource_id="payment-service",
            anomaly_type="log_error_burst",
            severity="HIGH",
            observed_value=12.0,
            expected_value=0.5,
            threshold=5.0,
            deviation=7.0,
            confidence=0.85,
            evidence_ids=[f"evt-l-{cid}"],
            source_dataset="live_simulation",
            source_type="log",
            explanation="payment-service error burst: ConnectionPoolTimeout",
        ),
        DetectionSignal(
            signal_id=f"sig-t-{cid}",
            event_id=f"evt-t-{cid}",
            detector_id="trace_latency",
            detector_type="trace",
            timestamp=t0 + timedelta(seconds=3),
            service_name="checkout-service",
            host="app-1",
            resource_id="checkout-service",
            anomaly_type="trace_slow_span",
            severity="HIGH",
            observed_value=1450.0,
            expected_value=45.0,
            threshold=500.0,
            deviation=950.0,
            confidence=0.84,
            evidence_ids=[f"evt-t-{cid}"],
            source_dataset="live_simulation",
            source_type="trace",
            explanation="checkout-service -> payment-service span latency 1450ms",
        ),
    ]
    cand = CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=t0,
        last_seen=t0 + timedelta(seconds=3),
        affected_services=["checkout-service", "payment-service", "postgres-db"],
        affected_resources=["checkout-service", "payment-service", "postgres-db"],
        detection_signals=sigs,
        related_event_ids=[s.event_id for s in sigs],
        correlation_reasons=["service_dependency:checkout-service->payment-service->postgres-db"],
        probable_symptoms=["db_connection_saturation", "log_error_burst", "trace_slow_span"],
        severity="CRITICAL",
        confidence=0.89,
        status="OPEN",
    )
    return inc_svc.process_candidate(cand).incident_id


def test_full_multimodal_investigation_and_grounded_rca(tmp_path: Path) -> None:
    """Scenarios 1, 3-8: triage, parallel metrics/logs/traces, grounded RCA, critic ACCEPT."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    assert inc_svc.initialize_schema_and_seed()
    inc_id = _seed_multimodal_incident(inc_svc)

    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=MockInvestigationLLM())
    summary = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    detail = inv_svc.execute_investigation_sync(summary.id)

    assert detail.status == "ACCEPTED"
    assert detail.decision == "ACCEPT"
    assert detail.final_report is not None
    assert detail.selected_root_cause is not None
    assert detail.selected_root_cause["confidence_scale"] == "heuristic_uncalibrated"

    # Evidence IDs cited by RCA must be subset of real DB evidence IDs
    ev_ids_in_db = {e.id for e in inc_svc.get_evidence(inc_id).evidence}
    cited = set(detail.selected_root_cause["supporting_evidence_ids"])
    assert cited and cited.issubset(ev_ids_in_db)

    execs = inv_svc.get_agent_executions(detail.id)
    executed_agents = {e.agent_name for e in execs}
    assert {
        "context_loader",
        "triage_agent",
        "metrics_agent",
        "log_agent",
        "trace_agent",
        "rca_agent",
        "critic_agent",
    }.issubset(executed_agents)

    graph_info = inv_svc.get_graph_info(detail.id)
    assert graph_info.checkpoints_persisted >= 4
    assert "StateGraph" not in graph_info.mermaid and "flowchart TD" in graph_info.mermaid


def test_critic_rejects_unsupported_claims_and_handles_inconclusive(tmp_path: Path) -> None:
    """Scenarios 9, 10, 11: Critic rejects hallucinated IDs; zero evidence produces INCONCLUSIVE."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inc_id = _seed_multimodal_incident(inc_svc, cid="cand-critic-1")

    # Scenario 9: RCA hallucinates fabricated ID -> Critic rejects ACCEPT!
    bad_llm = MockInvestigationLLM(hallucinate_unsupported_claim=True)
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=bad_llm)
    s1 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    d1 = inv_svc.execute_investigation_sync(s1.id)
    assert d1.status == "INCONCLUSIVE"
    assert d1.decision == "INSUFFICIENT_EVIDENCE"
    assert d1.selected_root_cause is None
    assert d1.final_report is not None
    assert d1.final_report["critic_verdict"]["unsupported_claims"]

    # Scenario 11: Incident with no telemetry evidence -> INCONCLUSIVE
    from app.database.session import transaction_scope
    from app.incidents.models import IncidentRecord

    with transaction_scope(inc_svc.session_factory) as s:
        empty_inc = IncidentRecord(
            incident_number="INC-EMPTY-1",
            fingerprint="fp-empty-1",
            title="Empty telemetry incident",
            status="OPEN",
            severity="LOW",
            confidence=0.2,
            primary_service="mystery-svc",
            affected_services=["mystery-svc"],
            first_seen_at=datetime.now(UTC),
            last_seen_at=datetime.now(UTC),
            source_candidate_id="cand-empty",
        )
        s.add(empty_inc)
        s.flush()
        empty_id = empty_inc.id

    inv_svc.set_llm(MockInvestigationLLM())
    s2 = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=empty_id))
    d2 = inv_svc.execute_investigation_sync(s2.id)
    assert d2.status == "INCONCLUSIVE"
    assert d2.decision == "INSUFFICIENT_EVIDENCE"


def test_fault_handling_ollama_down_malformed_timeout_retries_and_resume(tmp_path: Path) -> None:
    """Scenarios 12, 13, 14, 15, 16: Ollama down, malformed JSON, timeout, bounded retry & checkpoint resume."""
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inc_id = _seed_multimodal_incident(inc_svc, cid="cand-fault-1")

    # Scenario 12: Ollama unavailable -> FAILED gracefully preserving partial context & agent failure history
    inv_down = InvestigationService(
        settings, incident_service=inc_svc, llm=MockInvestigationLLM(simulate_ollama_unavailable=True)
    )
    s_down = inv_down.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    d_down = inv_down.execute_investigation_sync(s_down.id)
    assert d_down.status == "FAILED"
    assert d_down.error_details and "OllamaUnavailableError" in d_down.error_details
    assert d_down.state_snapshot.get("tool_results_cache")  # Tools still ran cleanly during context_loader

    # Scenario 15: Swap healthy LLM and resume from checkpoint -> completes ACCEPTED & reuses cached tools!
    inv_down.set_llm(MockInvestigationLLM())
    d_resumed = inv_down.execute_investigation_sync(s_down.id, resume_from_checkpoint=True)
    assert d_resumed.status == "ACCEPTED"
    execs_resumed = inv_down.get_agent_executions(s_down.id)
    ctx_after = [e for e in execs_resumed if e.agent_name == "context_loader"][-1]
    assert all(tc.get("cache_hit") is True for tc in ctx_after.tool_calls)

    # Scenario 13: Malformed output hits bounded retries cleanly
    inv_mal = InvestigationService(
        settings, incident_service=inc_svc, llm=MockInvestigationLLM(malformed_agents={"rca_agent"})
    )
    s_mal = inv_mal.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id, allow_duplicate=True))
    d_mal = inv_mal.execute_investigation_sync(s_mal.id)
    assert d_mal.status == "FAILED"
    rca_exec = [e for e in inv_mal.get_agent_executions(s_mal.id) if e.agent_name == "rca_agent"][-1]
    assert rca_exec.status == "FAILED" and rca_exec.retry_count == settings.investigation_max_retries

    # Scenario 14 & 16: Timeout specialist + fail-once retry succeeds
    inv_mix = InvestigationService(
        settings,
        incident_service=inc_svc,
        llm=MockInvestigationLLM(timeout_agents={"log_agent"}, fail_once_agents={"metrics_agent"}),
    )
    s_mix = inv_mix.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id, allow_duplicate=True))
    inv_mix.execute_investigation_sync(s_mix.id)
    hist_mix = {e.agent_name: e for e in inv_mix.get_agent_executions(s_mix.id)}
    assert hist_mix["log_agent"].status == "FAILED"
    assert "AgentTimeoutError" in str(hist_mix["log_agent"].error_details)
    assert hist_mix["metrics_agent"].status == "SUCCESS" and hist_mix["metrics_agent"].retry_count == 1


def test_investigation_rest_api_duplicate_guard_and_cancellation(tmp_path: Path) -> None:
    """Scenarios 2, 17: Invalid incident rejected, non-blocking POST, duplicate guard, API endpoints."""
    settings = _sqlite_settings(tmp_path)
    app = create_app(settings)
    inc_svc: IncidentService = app.state.incident_service
    inc_svc.initialize_schema_and_seed()
    app.state.investigation_service.set_llm(MockInvestigationLLM())
    inc_id = _seed_multimodal_incident(inc_svc, cid="cand-api-1")
    headers = {"X-API-Key": "phase05-key"}

    with TestClient(app) as client:
        # Scenario 2: Invalid incident ID rejected with 404
        missing = client.post("/api/v1/investigations/", headers=headers, json={"incident_id": "nonexistent-inc"})
        assert missing.status_code == 404

        # Scenario 17: Duplicate active investigation rejected cleanly at service/API boundary
        active_rec = app.state.investigation_service.start_investigation_record(
            InvestigationCreateRequest(incident_id=inc_id)
        )
        dup_resp = client.post("/api/v1/investigations/", headers=headers, json={"incident_id": inc_id})
        assert dup_resp.status_code == 409

        # Cancel active investigation
        can_resp = client.post(f"/api/v1/investigations/{active_rec.id}/cancel", headers=headers)
        assert can_resp.status_code == 200 and can_resp.json()["status"] == "CANCELLED"

        # Now launch non-blocking investigation cleanly
        create_resp = client.post("/api/v1/investigations/", headers=headers, json={"incident_id": inc_id})
        assert create_resp.status_code == 202
        inv_id = create_resp.json()["id"]

        # Wait briefly for background thread completion
        for _ in range(40):
            cur = client.get(f"/api/v1/investigations/{inv_id}").json()
            if cur["status"] in {"ACCEPTED", "INCONCLUSIVE", "FAILED"}:
                break
            time.sleep(0.05)

        assert cur["status"] == "ACCEPTED"
        assert client.get("/api/v1/investigations/").json()["total"] >= 2
        assert client.get(f"/api/v1/investigations/{inv_id}/graph").json()["checkpoints_persisted"] >= 4
        assert len(client.get(f"/api/v1/investigations/{inv_id}/agents").json()) >= 7
        assert client.get(f"/api/v1/investigations/{inv_id}/report").json()["decision"] == "ACCEPT"
        assert "sentinelops_investigations_total" in client.get("/metrics").text
