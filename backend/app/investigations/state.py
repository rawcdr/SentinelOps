"""Strongly typed shared LangGraph InvestigationState with deterministic reducers."""

import operator
from typing import Annotated, Any, TypedDict


def _merge_unique_str(left: list[str] | None, right: list[str] | None) -> list[str]:
    """Combine string IDs across parallel specialist branches without duplicates."""
    seen: list[str] = list(left or [])
    existing = set(seen)
    for item in right or []:
        if item and item not in existing:
            seen.append(item)
            existing.add(item)
    return seen


def _merge_dict(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    """Merge bounded cached tool dictionaries deterministically across steps/resumes."""
    out = dict(left or {})
    out.update(right or {})
    return out


def _merge_error(left: str | None, right: str | None) -> str | None:
    """Combine parallel node errors without raising INVALID_CONCURRENT_GRAPH_UPDATE."""
    if right is None:
        return None
    if not left:
        return right
    if right in left:
        return left
    return f"{left}; {right}"


class InvestigationState(TypedDict, total=False):
    """Shared typed LangGraph state exchanged cleanly between all investigation nodes."""

    investigation_id: str
    incident_id: str
    incident_context: dict[str, Any]
    incident_severity: str
    affected_services: list[str]
    investigation_plan: dict[str, Any]
    available_evidence: list[dict[str, Any]]
    metrics_findings: dict[str, Any]
    log_findings: dict[str, Any]
    trace_findings: dict[str, Any]
    candidate_root_causes: list[dict[str, Any]]
    selected_root_cause: dict[str, Any] | None
    confidence_score: float
    supporting_evidence: Annotated[list[str], _merge_unique_str]
    contradicting_evidence: Annotated[list[str], _merge_unique_str]
    unresolved_questions: Annotated[list[str], _merge_unique_str]
    agent_execution_history: Annotated[list[dict[str, Any]], operator.add]
    retry_count: int
    investigation_status: str
    final_report: dict[str, Any] | None

    # Internal orchestration tracking (never exposed as secrets)
    valid_tool_evidence_ids: Annotated[list[str], _merge_unique_str]
    tool_results_cache: Annotated[dict[str, Any], _merge_dict]
    historical_comparisons: list[dict[str, Any]]
    critic_verdict: dict[str, Any] | None
    critic_loops: int
    error_details: Annotated[str | None, _merge_error]
    focus_notes: str | None
    max_retries: int
    max_critic_loops: int
