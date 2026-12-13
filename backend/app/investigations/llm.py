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
    SpecialistLLMFinding,
    TriagePlanOutput,
)

TModel = TypeVar("TModel", bound=BaseModel)


class OllamaUnavailableError(RuntimeError):
    """Raised when local Ollama inference endpoint is unreachable or model is missing."""


class AgentTimeoutError(TimeoutError):
    """Raised when LLM generation exceeds the configured timeout."""


class MalformedLLMResponseError(ValueError):
    """Raised when LLM output fails JSON extraction or Pydantic schema validation."""

    def __init__(self, message: str, *, validation_feedback: str = "") -> None:
        super().__init__(message)
        self.validation_feedback = validation_feedback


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
        retry_feedback: str | None = None,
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


_SCHEMA_GUIDE_HINTS: dict[str, str] = {
    "TriagePlanOutput": (
        '{"incident_summary":"<actual incident summary>","priorities":["<step1>"],'
        '"focus_agents":["metrics","logs","traces"],"hypotheses_to_check":["<hypothesis>"],"rationale":"<reason>"}'
    ),
    "SpecialistLLMFinding": (
        '{"agent_name":"<your_agent_name>","summary":"<concise finding from actual evidence>",'
        '"observations":["<observed fact>"],"anomalies_detected":["<anomaly>"],'
        '"suspected_services":["<service_from_evidence>"],"evidence_ids":["<real_evidence_id>"],'
        '"contradicting_evidence_ids":[],"missing_information":[],"temporal_sequence":["<ts: service>"],'
        '"confidence_heuristic":0.8}'
    ),
    "SpecialistFinding": (
        '{"agent_name":"<your_agent_name>","summary":"<concise finding from actual evidence>",'
        '"observations":["<observed fact>"],"anomalies_detected":["<anomaly>"],'
        '"suspected_services":["<service_from_evidence>"],"evidence_ids":["<real_evidence_id>"],'
        '"contradicting_evidence_ids":[],"missing_information":[],"temporal_sequence":["<ts: service>"],'
        '"confidence_heuristic":0.8}'
    ),
    "RCAAnalysisOutput": (
        '{"candidate_root_causes":[{"root_cause_description":"<actual cause from evidence>",'
        '"affected_service":"<root_service_from_evidence>","supporting_evidence_ids":["<real_valid_evidence_id>"],'
        '"contradicting_evidence_ids":[],"timeline_observations":["<observation>"],"reasoning_summary":"<reasoning>",'
        '"confidence_score":0.8,"confidence_scale":"heuristic_uncalibrated","alternative_hypotheses":["<alt>"],'
        '"missing_information":[],"recommended_next_action":"<next inspection step>","status":"SUPPORTED"}],'
        '"selected_root_cause":{"root_cause_description":"<same primary cause>","affected_service":"<root_service>",'
        '"supporting_evidence_ids":["<real_valid_evidence_id>"],"contradicting_evidence_ids":[],'
        '"timeline_observations":["<observation>"],"reasoning_summary":"<reasoning>","confidence_score":0.8,'
        '"confidence_scale":"heuristic_uncalibrated","alternative_hypotheses":[],"missing_information":[],'
        '"recommended_next_action":"<next inspection step>","status":"SUPPORTED"},'
        '"contradicting_evidence":[],"unresolved_questions":[]}'
    ),
    "CriticVerdict": (
        '{"decision":"ACCEPT|INVESTIGATE_MORE|INSUFFICIENT_EVIDENCE|FAILED",'
        '"verified_evidence_ids":["<real_verified_id>"],"unsupported_claims":[],"contradictions_found":[],'
        '"evidence_completeness_score":0.8,"follow_up_targets":[],"unresolved_questions":[],'
        '"rationale":"<concise verification rationale>"}'
    ),
}


def _build_ollama_json_schema(output_schema: type[BaseModel]) -> dict[str, Any]:
    """Build strict JSON Schema for Ollama constrained decoding without optional-empty RCA collapse."""
    schema = output_schema.model_json_schema()
    schema.setdefault("additionalProperties", False)
    if output_schema is RCAAnalysisOutput:
        schema["required"] = [
            "candidate_root_causes",
            "selected_root_cause",
            "contradicting_evidence",
            "unresolved_questions",
        ]
        defs = schema.get("$defs", {})
        if "RootCauseHypothesis" in defs:
            defs["RootCauseHypothesis"]["required"] = [
                "root_cause_description",
                "affected_service",
                "supporting_evidence_ids",
                "reasoning_summary",
                "confidence_score",
                "recommended_next_action",
                "status",
            ]
    elif output_schema is SpecialistLLMFinding:
        schema["required"] = [
            "agent_name",
            "summary",
            "observations",
            "anomalies_detected",
            "suspected_services",
            "evidence_ids",
            "confidence_heuristic",
        ]
    elif output_schema is TriagePlanOutput:
        schema["required"] = ["incident_summary", "priorities", "focus_agents", "hypotheses_to_check", "rationale"]
    elif output_schema is CriticVerdict:
        schema["required"] = ["decision", "verified_evidence_ids", "unsupported_claims", "rationale"]
    return schema


def _format_validation_feedback(exc: Exception) -> str:
    """Format concise actionable field feedback for retry prompts without bloated tracebacks."""
    if isinstance(exc, ValidationError):
        parts: list[str] = []
        for err in exc.errors()[:6]:
            loc = ".".join(str(p) for p in err.get("loc", ())) or "<root>"
            parts.append(f"{loc}: {err.get('msg', err.get('type', 'invalid'))}")
        return "; ".join(parts)
    return str(exc)[:300]


class SharedOllamaClient:
    """Thread-safe singleton wrapper sharing ONE Ollama runtime and per-schema GBNF JSON constraints."""

    _instances: dict[tuple[str, str, str, int], ChatOllama] = {}
    _lock = threading.Lock()

    def __init__(
        self,
        *,
        base_url: str = "http://localhost:11434",
        model_name: str = "llama3.2:3b",
        default_timeout_s: float = 30.0,
        num_predict: int = 640,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.default_timeout_s = default_timeout_s
        self.num_predict = num_predict
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinelops-ollama")
        self._invoke_lock = threading.Lock()

    def _get_shared_model(self, output_schema: type[BaseModel], timeout_s: float) -> ChatOllama:
        schema_name = output_schema.__name__
        key = (self.base_url, self.model_name, schema_name, self.num_predict)
        effective_timeout = timeout_s if timeout_s > 0 else self.default_timeout_s
        with self._lock:
            inst = self._instances.get(key)
            if inst is None:
                inst = ChatOllama(
                    model=self.model_name,
                    base_url=self.base_url,
                    temperature=0.0,
                    num_predict=self.num_predict,
                    format=_build_ollama_json_schema(output_schema),
                    client_kwargs={"timeout": effective_timeout},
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
        retry_feedback: str | None = None,
    ) -> LLMCallResult:
        """Execute shared ChatOllama inference with schema constraints and strict Pydantic validation."""
        t0 = time.perf_counter()
        effective_timeout = timeout_s if timeout_s > 0 else self.default_timeout_s
        llm = self._get_shared_model(output_schema, effective_timeout)
        guide_json = _SCHEMA_GUIDE_HINTS.get(
            output_schema.__name__,
            json.dumps(output_schema.model_json_schema(), indent=None),
        )
        feedback_clause = f"\nCORRECTION REQUIRED FROM PREVIOUS ATTEMPT: {retry_feedback}" if retry_feedback else ""
        messages = [
            (
                "system",
                f"{system_prompt}\n"
                "Return ONLY one valid JSON object using the exact keys in this template "
                "(do NOT copy placeholder text or invent entities/evidence IDs not in input):\n"
                f"{guide_json}{feedback_clause}",
            ),
            ("human", json.dumps(user_payload, default=str)),
        ]

        with self._invoke_lock:
            fut = self._executor.submit(llm.invoke, messages)
            try:
                ai_msg = fut.result(timeout=effective_timeout)
            except FuturesTimeoutError as exc:
                fut.cancel()
                raise AgentTimeoutError(f"Agent '{agent_name}' exceeded {effective_timeout}s Ollama timeout") from exc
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
            feedback = _format_validation_feedback(exc)
            raise MalformedLLMResponseError(
                f"Malformed structured output from '{agent_name}': {exc}",
                validation_feedback=feedback,
            ) from exc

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
        self.call_history: list[dict[str, Any]] = []

    def invoke_structured(
        self,
        *,
        agent_name: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        output_schema: type[TModel],
        timeout_s: float = 30.0,
        retry_feedback: str | None = None,
    ) -> LLMCallResult:
        del system_prompt, timeout_s
        self._attempts[agent_name] = self._attempts.get(agent_name, 0) + 1
        self.call_history.append(
            {
                "agent_name": agent_name,
                "schema": output_schema.__name__,
                "attempt": self._attempts[agent_name],
                "retry_feedback": retry_feedback,
            }
        )
        if self.simulate_ollama_unavailable:
            raise OllamaUnavailableError("Mocked Ollama daemon unreachable")
        if agent_name in self.timeout_agents:
            raise AgentTimeoutError(f"Mocked timeout for {agent_name}")
        if agent_name in self.malformed_agents:
            raise MalformedLLMResponseError(
                f"Mocked invalid JSON schema for {agent_name}",
                validation_feedback=f"{agent_name}: mocked missing/extra fields",
            )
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
        elif output_schema in {SpecialistFinding, SpecialistLLMFinding}:
            items = user_payload.get("evidence_items", [])
            ev_ids = [str(it.get("evidence_id")) for it in items if it.get("evidence_id")]
            svcs = sorted({str(it.get("service_name")) for it in items if it.get("service_name")})
            anomalies = [str(it.get("summary", "")) for it in items[:5]]
            finding_cls: type[SpecialistFinding | SpecialistLLMFinding] = (
                SpecialistLLMFinding if output_schema is SpecialistLLMFinding else SpecialistFinding
            )
            parsed = finding_cls(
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
