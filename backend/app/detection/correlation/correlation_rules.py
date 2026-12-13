"""Deterministic correlation rules matching signals without assuming proximity=causality."""

from dataclasses import dataclass

from app.detection.correlation.service_graph import ServiceDependencyGraph
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal

_SYMPTOM_PAIRS: set[frozenset[str]] = {
    frozenset({"db_connection_saturation", "api_latency_high"}),
    frozenset({"db_connection_saturation", "http_error_rate_high"}),
    frozenset({"api_latency_high", "trace_slow_span"}),
    frozenset({"http_error_rate_high", "log_error_burst"}),
    frozenset({"http_error_rate_high", "trace_failed_span"}),
    frozenset({"service_unavailable", "http_error_rate_high"}),
    frozenset({"cpu_saturation", "api_latency_high"}),
    frozenset({"memory_pressure", "log_error_burst"}),
}


@dataclass(slots=True)
class CorrelationMatch:
    """Explicit explanation of why a signal matches an existing candidate."""

    matched: bool
    reasons: list[str]
    strength: float
    uncertain_notes: list[str]


def evaluate_signal_against_candidate(
    signal: DetectionSignal,
    candidate: CorrelatedIncidentCandidate,
    *,
    window_seconds: int,
    graph: ServiceDependencyGraph,
) -> CorrelationMatch:
    """Check whether ``signal`` correlates with ``candidate`` via identifiers, graph, or symptoms.

    Time proximity alone is NEVER sufficient to group signals across unrelated services.
    """
    dt_s = abs((signal.timestamp - candidate.last_seen).total_seconds())
    if dt_s > window_seconds:
        return CorrelationMatch(matched=False, reasons=[], strength=0.0, uncertain_notes=[])

    reasons: list[str] = []
    uncertain: list[str] = []
    strength = 0.0

    # 1. Shared identifiers (trace_id, host, resource_id)
    sig_trace = str(signal.metadata.get("trace_id") or "")
    cand_traces = {
        str(s.metadata.get("trace_id") or "") for s in candidate.detection_signals if s.metadata.get("trace_id")
    }
    if sig_trace and sig_trace in cand_traces:
        reasons.append(f"shared_trace_id:{sig_trace}")
        strength += 0.45

    if signal.host and signal.host in candidate.affected_resources:
        reasons.append(f"shared_host:{signal.host}")
        strength += 0.35

    if signal.resource_id and signal.resource_id in candidate.affected_resources:
        reasons.append(f"shared_resource_id:{signal.resource_id}")
        strength += 0.35

    # 2. Same service repeated/corroborated signals
    same_service = bool(signal.service_name and signal.service_name in candidate.affected_services)
    if same_service:
        reasons.append(f"same_service:{signal.service_name}")
        strength += 0.35

    # 3. Known service dependency graph edge
    dep_reasons: list[str] = []
    if signal.service_name:
        for svc in candidate.affected_services:
            dep = graph.relationship_reason(signal.service_name, svc)
            if dep:
                dep_reasons.append(dep)
    if dep_reasons:
        reasons.extend(sorted(set(dep_reasons)))
        strength += 0.35

    # 4. Symptom relationship bonus (only when connected by service/id/graph!)
    if reasons:
        reasons.append(f"time_window:{int(dt_s)}s<={window_seconds}s")
        for sym in candidate.probable_symptoms:
            if frozenset({signal.anomaly_type, sym}) in _SYMPTOM_PAIRS:
                reasons.append(f"symptom_pair:{sym}+{signal.anomaly_type}")
                strength += 0.20
                break
        if not sig_trace and not same_service and dep_reasons:
            uncertain.append(f"Correlated {signal.service_name} via static dependency graph without shared trace_id")
        return CorrelationMatch(
            matched=True,
            reasons=sorted(set(reasons)),
            strength=min(1.0, strength),
            uncertain_notes=uncertain,
        )

    # Unrelated services close in time must NOT be collapsed into one candidate
    return CorrelationMatch(matched=False, reasons=[], strength=0.0, uncertain_notes=[])
