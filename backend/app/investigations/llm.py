"""Shared Ollama inference provider and deterministic test mock LLM."""

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

import httpx
from langchain_ollama import ChatOllama
from pydantic import BaseModel, ValidationError

from app.investigations.schemas import (
    CriticVerdict,
    RCAAnalysisOutput,
    RootCauseHypothesis,
    SpecialistFinding,
    TriagePlanOutput,
)

TModel = TypeVar("TModel", bound=BaseModel)


class OllamaUnavailableError(RuntimeError):
    """Raised when local Ollama inference endpoint is unreachable or model is missing."""


class AgentTimeoutError(TimeoutError):
    """Raised when LLM generation exceeds the configured timeout."""


class MalformedLLMResponseError(ValueError):
    """Raised when LLM output fails JSON extraction or Pydantic schema validation."""


@dataclass(slots=True)
class LLMCallResult:
    """Validated structured response and actual observed inference metadata."""

    parsed: BaseModel
    model_used: str
    latency_ms: float
    input_tokens: int | None = None
    output_tokens: int | None = None


class InvestigationLLMProtocol(Protocol):
    """Contract shared between real SharedOllamaClient and mocked test LLMs."""

    model_name: str

    def invoke_structured(
        self,
        *,
        agent_name: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        output_schema: type[TModel],
        timeout_s: float = 30.0,
    ) -> LLMCallResult:
        """Invoke model for structured output matching ``output_schema``."""


def _extract_json_object(raw_text: str) -> str:
    text = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, flags=re.DOTALL)
    if fence:
        return fence.group(1).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        return text[start : end + 1]
    return text


_EXAMPLE_BY_SCHEMA: dict[str, str] = {
    "TriagePlanOutput": json.dumps(
        {
            "incident_summary": "High HTTP 5xx and DB connection pool saturation on checkout-service/postgres-db.",
            "priorities": ["Inspect postgres-db saturation", "Inspect payment-service errors"],
            "focus_agents": ["metrics", "logs", "traces"],
            "hypotheses_to_check": ["Database pool exhaustion cascading into upstream errors"],
            "rationale": "Multiple services affected downstream.",
        }
    ),
    "SpecialistFinding": json.dumps(
        {
            "agent_name": "metrics_agent",
            "summary": "Observed sustained metric threshold violations.",
            "observations": ["Metric pool utilization reached 0.98 (threshold 0.95)."],
            "anomalies_detected": ["db_connection_saturation"],
            "suspected_services": ["postgres-db"],
            "evidence_ids": ["<copy real evidence_id string from evidence_items>"],
            "contradicting_evidence_ids": [],
            "missing_information": [],
            "temporal_sequence": ["2026-12-13T10:30:00+00:00: postgres-db"],
            "confidence_heuristic": 0.85,
        }
    ),
    "RCAAnalysisOutput": json.dumps(
        {
            "candidate_root_causes": [
                {
                    "root_cause_description": (
                        "postgres-db connection pool saturation causing downstream payment-service errors."
                    ),
                    "affected_service": "postgres-db",
                    "supporting_evidence_ids": ["<copy real valid_evidence_ids string>"],
                    "contradicting_evidence_ids": [],
                    "timeline_observations": ["postgres-db pool saturated before downstream error burst"],
                    "reasoning_summary": "Downstream DB saturation precedes upstream service errors.",
                    "confidence_score": 0.8,
                    "confidence_scale": "heuristic_uncalibrated",
                    "alternative_hypotheses": ["Transient query lock"],
                    "missing_information": [],
                    "recommended_next_action": "Inspect active DB locks and connection pool limits.",
                    "status": "SUPPORTED",
                }
            ],
            "selected_root_cause": {
                "root_cause_description": (
                    "postgres-db connection pool saturation causing downstream payment-service errors."
                ),
                "affected_service": "postgres-db",
                "supporting_evidence_ids": ["<copy real valid_evidence_ids string>"],
                "contradicting_evidence_ids": [],
                "timeline_observations": ["postgres-db pool saturated before downstream error burst"],
                "reasoning_summary": "Downstream DB saturation precedes upstream service errors.",
                "confidence_score": 0.8,
                "confidence_scale": "heuristic_uncalibrated",
                "alternative_hypotheses": ["Transient query lock"],
                "missing_information": [],
                "recommended_next_action": "Inspect active DB locks and connection pool limits.",
                "status": "SUPPORTED",
            },
            "contradicting_evidence": [],
            "unresolved_questions": [],
        }
    ),
    "CriticVerdict": json.dumps(
        {
            "decision": "ACCEPT",
            "verified_evidence_ids": ["<copy verified evidence IDs present in verified_evidence_ids>"],
            "unsupported_claims": [],
            "contradictions_found": [],
            "evidence_completeness_score": 0.85,
            "follow_up_targets": [],
            "unresolved_questions": [],
            "rationale": "Selected root cause cites verified tool evidence IDs without contradictions.",
        }
    ),
}


class SharedOllamaClient:
    """Thread-safe singleton wrapper around ONE shared ChatOllama instance (never 6 models)."""

    _instances: dict[tuple[str, str], ChatOllama] = {}
    _lock = threading.Lock()

    def __init__(self, *, base_url: str = "http://localhost:11434", model_name: str = "llama3.2:3b") -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinelops-ollama")
        self._invoke_lock = threading.Lock()

    def _get_shared_model(self, timeout_s: float) -> ChatOllama:
        key = (self.base_url, self.model_name)
        with self._lock:
            inst = self._instances.get(key)
            if inst is None:
                inst = ChatOllama(
                    model=self.model_name,
                    base_url=self.base_url,
                    temperature=0.0,
                    format="json",
                    client_kwargs={"timeout": timeout_s},
                )
                self._instances[key] = inst
            return inst

    def is_available(self, timeout_s: float = 1.5) -> bool:
        """Non-blocking probe checking whether local Ollama responds on /api/tags."""
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=timeout_s)
            return resp.status_code == 200
        except Exception:
            return False

    def invoke_structured(
        self,
        *,
        agent_name: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        output_schema: type[TModel],
        timeout_s: float = 30.0,
    ) -> LLMCallResult:
        """Execute shared ChatOllama inference and validate output against ``output_schema``."""
        t0 = time.perf_counter()
        llm = self._get_shared_model(timeout_s)
        example_json = _EXAMPLE_BY_SCHEMA.get(
            output_schema.__name__,
            json.dumps(output_schema.model_json_schema(), indent=None),
        )
        messages = [
            (
                "system",
                f"{system_prompt}\n"
                "Return ONLY one valid JSON object matching the exact keys and types in this example "
                "(do NOT output a JSON Schema or include 'properties'/'type':'object'):\n"
                f"{example_json}\n"
                "Never invent evidence IDs. Use ONLY real IDs found in the input JSON.",
            ),
            ("human", json.dumps(user_payload, default=str)),
        ]

        with self._invoke_lock:
            fut = self._executor.submit(llm.invoke, messages)
            try:
                ai_msg = fut.result(timeout=timeout_s)
            except FuturesTimeoutError as exc:
                fut.cancel()
                raise AgentTimeoutError(f"Agent '{agent_name}' exceeded {timeout_s}s Ollama timeout") from exc
            except Exception as exc:
                msg = str(exc)
                lowered = msg.lower()
                if any(k in lowered for k in ("connection", "refused", "connect", "unreachable", "404", "not found")):
                    raise OllamaUnavailableError(f"Ollama unavailable at {self.base_url}: {exc}") from exc
                if "timed out" in lowered or "timeout" in lowered:
                    raise AgentTimeoutError(f"Agent '{agent_name}' timed out: {exc}") from exc
                raise OllamaUnavailableError(f"Ollama invocation error for '{agent_name}': {exc}") from exc

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        raw_content = str(getattr(ai_msg, "content", ""))
        json_text = _extract_json_object(raw_content)
        try:
            parsed = output_schema.model_validate_json(json_text)
        except (ValidationError, ValueError) as exc:
            raise MalformedLLMResponseError(f"Malformed structured output from '{agent_name}': {exc}") from exc

        meta = getattr(ai_msg, "response_metadata", {}) or {}
        usage = getattr(ai_msg, "usage_metadata", None) or {}
        in_tok = usage.get("input_tokens") if isinstance(usage, dict) else None
        out_tok = usage.get("output_tokens") if isinstance(usage, dict) else None
        if in_tok is None and "prompt_eval_count" in meta:
            in_tok = int(meta["prompt_eval_count"])
        if out_tok is None and "eval_count" in meta:
            out_tok = int(meta["eval_count"])

        return LLMCallResult(
            parsed=parsed,
            model_used=self.model_name,
            latency_ms=latency_ms,
            input_tokens=int(in_tok) if in_tok is not None else None,
            output_tokens=int(out_tok) if out_tok is not None else None,
        )


class MockInvestigationLLM:
    """Deterministic evidence-grounded LLM double for Docker/Ollama-free testing."""

    def __init__(
        self,
        *,
        model_name: str = "mock-llama3.2:3b",
        simulate_ollama_unavailable: bool = False,
        malformed_agents: set[str] | None = None,
        timeout_agents: set[str] | None = None,
        fail_once_agents: set[str] | None = None,
        hallucinate_unsupported_claim: bool = False,
    ) -> None:
        self.model_name = model_name
        self.simulate_ollama_unavailable = simulate_ollama_unavailable
        self.malformed_agents = malformed_agents or set()
        self.timeout_agents = timeout_agents or set()
        self.fail_once_agents = fail_once_agents or set()
        self.hallucinate_unsupported_claim = hallucinate_unsupported_claim
        self._attempts: dict[str, int] = {}

    def invoke_structured(
        self,
        *,
        agent_name: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        output_schema: type[TModel],
        timeout_s: float = 30.0,
    ) -> LLMCallResult:
        del system_prompt, timeout_s
        self._attempts[agent_name] = self._attempts.get(agent_name, 0) + 1
        if self.simulate_ollama_unavailable:
            raise OllamaUnavailableError("Mocked Ollama daemon unreachable")
        if agent_name in self.timeout_agents:
            raise AgentTimeoutError(f"Mocked timeout for {agent_name}")
        if agent_name in self.malformed_agents:
            raise MalformedLLMResponseError(f"Mocked invalid JSON schema for {agent_name}")
        if agent_name in self.fail_once_agents and self._attempts[agent_name] == 1:
            raise AgentTimeoutError(f"Transient first-attempt timeout for {agent_name}")

        t0 = time.perf_counter()
        if output_schema is TriagePlanOutput:
            svcs = user_payload.get("affected_services", [])
            parsed: BaseModel = TriagePlanOutput(
                incident_summary=f"Triage of incident impacting {', '.join(svcs) or 'unknown services'}",
                priorities=["Analyze metric anomalies", "Inspect error logs", "Review trace latencies"],
                focus_agents=["metrics", "logs", "traces"],
                hypotheses_to_check=[f"Resource/error degradation on {svcs[0] if svcs else 'primary service'}"],
                rationale="Fan out across metrics, logs, and traces before causal synthesis.",
            )
        elif output_schema is SpecialistFinding:
            items = user_payload.get("evidence_items", [])
            ev_ids = [str(it.get("evidence_id")) for it in items if it.get("evidence_id")]
            svcs = sorted({str(it.get("service_name")) for it in items if it.get("service_name")})
            anomalies = [str(it.get("summary", "")) for it in items[:5]]
            parsed = SpecialistFinding(
                agent_name=agent_name,
                summary=(
                    f"{agent_name} observed {len(ev_ids)} tool evidence item(s)"
                    if ev_ids
                    else f"{agent_name} found no matching evidence"
                ),
                observations=anomalies,
                anomalies_detected=[
                    str(it.get("structured_payload", {}).get("anomaly_type", "anomaly")) for it in items[:5]
                ],
                suspected_services=svcs,
                evidence_ids=ev_ids,
                missing_information=[] if ev_ids else [f"No {agent_name} evidence present"],
                temporal_sequence=[f"{it.get('timestamp')}: {it.get('service_name')}" for it in items[:5]],
                confidence_heuristic=0.82 if ev_ids else 0.15,
            )
        elif output_schema is RCAAnalysisOutput:
            ev_ids = [str(e) for e in user_payload.get("valid_evidence_ids", [])]
            if self.hallucinate_unsupported_claim:
                parsed = RCAAnalysisOutput(
                    candidate_root_causes=[
                        RootCauseHypothesis(
                            root_cause_description="Kernel firmware bug fabricated without evidence",
                            affected_service="unknown-kernel",
                            supporting_evidence_ids=["fabricated-ev-9999"],
                            reasoning_summary="Unsupported claim test.",
                            confidence_score=0.91,
                            recommended_next_action="Verify kernel logs",
                            status="SUPPORTED",
                        )
                    ],
                    selected_root_cause=RootCauseHypothesis(
                        root_cause_description="Kernel firmware bug fabricated without evidence",
                        affected_service="unknown-kernel",
                        supporting_evidence_ids=["fabricated-ev-9999"],
                        reasoning_summary="Unsupported claim test.",
                        confidence_score=0.91,
                        recommended_next_action="Verify kernel logs",
                        status="SUPPORTED",
                    ),
                )
            elif not ev_ids:
                inc = RootCauseHypothesis(
                    root_cause_description="Insufficient grounded evidence to establish a root cause.",
                    affected_service=str(user_payload.get("primary_service", "unknown")),
                    supporting_evidence_ids=[],
                    reasoning_summary="Specialist agents returned zero corroborating tool evidence.",
                    confidence_score=0.1,
                    recommended_next_action="Collect additional telemetry and check upstream dependencies.",
                    status="INCONCLUSIVE",
                )
                parsed = RCAAnalysisOutput(
                    candidate_root_causes=[inc],
                    selected_root_cause=inc,
                    unresolved_questions=["No telemetry evidence available for any modality."],
                )
            else:
                target_svc = str(
                    user_payload.get("downstream_suspected_service") or user_payload.get("primary_service", "unknown")
                )
                symptoms = user_payload.get("observed_anomalies", [])
                hyp = RootCauseHypothesis(
                    root_cause_description=(
                        f"Degradation in {target_svc} evidenced by {', '.join(symptoms[:3]) or 'telemetry anomalies'}"
                    ),
                    affected_service=target_svc,
                    supporting_evidence_ids=ev_ids,
                    contradicting_evidence_ids=list(user_payload.get("contradicting_evidence", [])),
                    timeline_observations=list(user_payload.get("timeline_highlights", []))[:5],
                    reasoning_summary=(
                        f"Grounded across {len(ev_ids)} tool-verified evidence record(s); "
                        "downstream service prioritized over upstream symptoms."
                    ),
                    confidence_score=min(0.88, 0.45 + 0.12 * len(ev_ids)),
                    alternative_hypotheses=["Transient upstream traffic burst or downstream timeout"],
                    missing_information=[],
                    recommended_next_action=f"Inspect {target_svc} saturation metrics and error logs.",
                    status="SUPPORTED",
                )
                parsed = RCAAnalysisOutput(
                    candidate_root_causes=[hyp],
                    selected_root_cause=hyp,
                    contradicting_evidence=list(user_payload.get("contradicting_evidence", [])),
                )
        elif output_schema is CriticVerdict:
            selected = user_payload.get("selected_root_cause") or {}
            verified = [str(e) for e in selected.get("supporting_evidence_ids", [])]
            unsupported = list(user_payload.get("unsupported_claims", []))
            contradictions = list(user_payload.get("contradicting_evidence", []))
            if unsupported or not verified:
                parsed = CriticVerdict(
                    decision="INSUFFICIENT_EVIDENCE",
                    verified_evidence_ids=verified,
                    unsupported_claims=unsupported or ["Selected hypothesis lacks verified evidence IDs"],
                    contradictions_found=contradictions,
                    evidence_completeness_score=0.2,
                    follow_up_targets=["metrics", "logs", "traces"],
                    unresolved_questions=["Missing verified supporting telemetry evidence."],
                    rationale="Rejected by Critic: insufficient or ungrounded supporting evidence.",
                )
            else:
                parsed = CriticVerdict(
                    decision="ACCEPT",
                    verified_evidence_ids=verified,
                    unsupported_claims=[],
                    contradictions_found=contradictions,
                    evidence_completeness_score=0.85,
                    follow_up_targets=[],
                    unresolved_questions=[],
                    rationale="All cited evidence IDs verified against tool outputs.",
                )
        else:
            raise ValueError(f"Unsupported schema in MockInvestigationLLM: {output_schema}")

        return LLMCallResult(
            parsed=parsed,
            model_used=self.model_name,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            input_tokens=None,
            output_tokens=None,
        )
