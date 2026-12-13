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


def test_sprint01_strict_schemas_and_empty_rca_rejection() -> None:
    """Validate strict schema enforcement across valid, missing, invalid JSON, extra keys, and empty RCA."""
    import json
    from unittest.mock import MagicMock

    import pytest
    from app.investigations.llm import MalformedLLMResponseError, SharedOllamaClient
    from app.investigations.schemas import (
        CriticVerdict,
        RCAAnalysisOutput,
        SpecialistFinding,
        SpecialistLLMFinding,
        TriagePlanOutput,
    )
    from pydantic import ValidationError

    # 1. Valid strict responses validate cleanly
    valid_triage = TriagePlanOutput.model_validate_json(
        json.dumps(
            {
                "incident_summary": "High DB pool latency",
                "priorities": ["Inspect pool"],
                "focus_agents": ["metrics"],
                "hypotheses_to_check": ["Pool exhaustion"],
                "rationale": "Latency matches saturation",
            }
        )
    )
    assert valid_triage.incident_summary == "High DB pool latency"

    # 2. Missing required fields rejected
    with pytest.raises(ValidationError):
        SpecialistLLMFinding.model_validate_json(json.dumps({"evidence_ids": ["ev-1"]}))

    # 3. Invalid JSON rejected cleanly by SharedOllamaClient
    bad_client = SharedOllamaClient(base_url="http://127.0.0.1:11434", model_name="llama3.2:3b")
    mock_chat = MagicMock()
    mock_chat.invoke.return_value = MagicMock(content="{not valid json", response_metadata={})
    bad_client._get_shared_model = lambda _s, _t: mock_chat  # type: ignore[method-assign]
    with pytest.raises(MalformedLLMResponseError) as mal_exc:
        bad_client.invoke_structured(
            agent_name="trace_agent",
            system_prompt="test",
            user_payload={"evidence_items": []},
            output_schema=SpecialistLLMFinding,
        )
    assert mal_exc.value.validation_feedback

    # 4. Extra / misspelled keys rejected (e.g. candidate_root_cause typo & empty default-only RCA)
    with pytest.raises(ValidationError):
        RCAAnalysisOutput.model_validate_json(
            json.dumps(
                {
                    "candidate_root_cause": {
                        "root_cause_description": "Typo key",
                        "affected_service": "orders",
                        "reasoning_summary": "x",
                        "confidence_score": 0.5,
                        "recommended_next_action": "y",
                    }
                }
            )
        )
    with pytest.raises(ValidationError):
        RCAAnalysisOutput.model_validate_json("{}")
    with pytest.raises(ValidationError):
        CriticVerdict.model_validate_json(json.dumps({"decision": "ACCEPT", "rationale": "ok", "extra_field": 1}))

    # Deterministic metadata injection on SpecialistFinding without asking LLM for tool_calls
    llm_finding = SpecialistLLMFinding(agent_name="LLM Label", summary="DB saturated", evidence_ids=["ev-1", "fake"])
    domain = SpecialistFinding.from_llm_finding(
        llm_finding,
        agent_name="metrics_agent",
        tool_calls=[{"tool_name": "query_metric_history", "duration_ms": 1.2}],
        fallback_used=False,
        grounded_evidence_ids=["ev-1"],
    )
    assert domain.agent_name == "metrics_agent"
    assert domain.evidence_ids == ["ev-1"]
    assert len(domain.tool_calls) == 1
    assert domain.fallback_used is False


def test_sprint01_retry_feedback_caching_timeout_and_skipped_specialists(tmp_path: Path) -> None:
    """Verify validation-aware retries, schema-specific caching, timeout wiring, and SKIPPED_NO_EVIDENCE."""
    import time as pytime
    from typing import Any
    from unittest.mock import patch

    from app.investigations.llm import AgentTimeoutError, MalformedLLMResponseError, SharedOllamaClient
    from app.investigations.schemas import CriticVerdict, RCAAnalysisOutput, SpecialistLLMFinding, TriagePlanOutput

    # 1. Schema-specific client caching shares one base_url+model runtime while caching distinct schemas
    SharedOllamaClient._instances.clear()
    c = SharedOllamaClient(base_url="http://127.0.0.1:11434", model_name="llama3.2:3b", num_predict=512)
    m_triage_1 = c._get_shared_model(TriagePlanOutput, 15.0)
    m_triage_2 = c._get_shared_model(TriagePlanOutput, 15.0)
    m_spec = c._get_shared_model(SpecialistLLMFinding, 15.0)
    m_rca = c._get_shared_model(RCAAnalysisOutput, 15.0)
    m_crit = c._get_shared_model(CriticVerdict, 15.0)
    assert m_triage_1 is m_triage_2
    assert len({id(m_triage_1), id(m_spec), id(m_rca), id(m_crit)}) == 4
    assert isinstance(m_spec.format, dict) and m_spec.format.get("additionalProperties") is False
    assert m_spec.num_predict == 512

    # 2. Configured timeout wiring raises AgentTimeoutError cleanly when model stalls
    slow_client = SharedOllamaClient(
        base_url="http://127.0.0.1:11434", model_name="llama3.2:3b", default_timeout_s=0.15
    )
    with patch.object(slow_client, "_get_shared_model") as mock_get:
        mock_get.return_value.invoke.side_effect = lambda _msgs: pytime.sleep(0.5)
        try:
            slow_client.invoke_structured(
                agent_name="triage_agent",
                system_prompt="test",
                user_payload={},
                output_schema=TriagePlanOutput,
                timeout_s=0.15,
            )
            raise AssertionError("Expected AgentTimeoutError")
        except AgentTimeoutError as exc:
            assert "0.15s" in str(exc)

    # 3. Validation-aware retries NEVER repeat identical prompts after validation failure
    settings = _sqlite_settings(tmp_path)
    inc_svc = IncidentService(settings, create_schema_on_startup=True)
    inc_svc.initialize_schema_and_seed()
    inc_id = _seed_multimodal_incident(inc_svc, cid="cand-retry-fb")

    class _RecoverOnRetryLLM(MockInvestigationLLM):
        def __init__(self) -> None:
            super().__init__()
            self.seen_feedbacks: list[str | None] = []

        def invoke_structured(
            self,
            *,
            agent_name: str,
            system_prompt: str,
            user_payload: dict[str, Any],
            output_schema: type[Any],
            timeout_s: float = 30.0,
            retry_feedback: str | None = None,
        ) -> Any:
            if agent_name == "rca_agent":
                self.seen_feedbacks.append(retry_feedback)
                if len(self.seen_feedbacks) == 1:
                    raise MalformedLLMResponseError(
                        "Invalid RCA key",
                        validation_feedback="candidate_root_cause: Extra inputs are not permitted",
                    )
            return super().invoke_structured(
                agent_name=agent_name,
                system_prompt=system_prompt,
                user_payload=user_payload,
                output_schema=output_schema,
                timeout_s=timeout_s,
                retry_feedback=retry_feedback,
            )

    retry_llm = _RecoverOnRetryLLM()
    inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=retry_llm)
    s_rec = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
    d_rec = inv_svc.execute_investigation_sync(s_rec.id)
    assert d_rec.status == "ACCEPTED"
    assert retry_llm.seen_feedbacks[0] is None
    assert retry_llm.seen_feedbacks[1] is not None and "Extra inputs are not permitted" in retry_llm.seen_feedbacks[1]

    # 4. Contradictory evidence recorded & handled by Critic; empty specialists marked SKIPPED_NO_EVIDENCE
    class _ContradictionAndSingleModalityLLM(MockInvestigationLLM):
        def invoke_structured(
            self,
            *,
            agent_name: str,
            system_prompt: str,
            user_payload: dict[str, Any],
            output_schema: type[Any],
            timeout_s: float = 30.0,
            retry_feedback: str | None = None,
        ) -> Any:
            res = super().invoke_structured(
                agent_name=agent_name,
                system_prompt=system_prompt,
                user_payload=user_payload,
                output_schema=output_schema,
                timeout_s=timeout_s,
                retry_feedback=retry_feedback,
            )
            if output_schema is CriticVerdict:
                res.parsed = CriticVerdict(
                    decision="INSUFFICIENT_EVIDENCE",
                    verified_evidence_ids=[],
                    unsupported_claims=[],
                    contradictions_found=["Upstream latency contradicts healthy DB metrics"],
                    evidence_completeness_score=0.3,
                    follow_up_targets=["traces"],
                    unresolved_questions=["Resolve contradiction"],
                    rationale="Contradictory findings detected.",
                )
            return res

    # Metric-only incident -> log_agent and trace_agent MUST record SKIPPED_NO_EVIDENCE without LLM calls
    t0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    m_sig = DetectionSignal(
        signal_id="sig-only-m",
        event_id="evt-only-m",
        detector_id="rule_cpu",
        detector_type="rule",
        timestamp=t0,
        service_name="orders",
        host="h1",
        resource_id="orders",
        anomaly_type="cpu_saturation",
        severity="HIGH",
        observed_value=95.0,
        expected_value=30.0,
        threshold=80.0,
        deviation=15.0,
        confidence=0.9,
        evidence_ids=["evt-only-m"],
        source_dataset="unit",
        source_type="metric",
        explanation="orders CPU spike",
    )
    cand_m = CorrelatedIncidentCandidate(
        candidate_id="cand-only-m",
        first_seen=t0,
        last_seen=t0,
        affected_services=["orders"],
        affected_resources=["orders"],
        detection_signals=[m_sig],
        related_event_ids=["evt-only-m"],
        correlation_reasons=["rule"],
        probable_symptoms=["cpu_saturation"],
        severity="HIGH",
        confidence=0.9,
        status="OPEN",
    )
    inc_m = inc_svc.process_candidate(cand_m).incident_id
    skip_llm = _ContradictionAndSingleModalityLLM()
    inv_svc.set_llm(skip_llm)
    s_m = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_m))
    d_m = inv_svc.execute_investigation_sync(s_m.id)
    assert d_m.status == "INCONCLUSIVE"
    assert d_m.final_report is not None
    assert d_m.final_report["critic_verdict"]["contradictions_found"] == [
        "Upstream latency contradicts healthy DB metrics"
    ]
    execs_m = {e.agent_name: e for e in inv_svc.get_agent_executions(s_m.id)}
    assert execs_m["metrics_agent"].status == "SUCCESS"
    assert execs_m["log_agent"].status == "SKIPPED_NO_EVIDENCE"
    assert execs_m["log_agent"].model_used == "deterministic_no_evidence"
    assert execs_m["trace_agent"].status == "SKIPPED_NO_EVIDENCE"
    # Verify neither skipped agent invoked the LLM
    called_agents = {c["agent_name"] for c in skip_llm.call_history}
    assert "log_agent" not in called_agents and "trace_agent" not in called_agents
