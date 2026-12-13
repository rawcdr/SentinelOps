"""LangGraph StateGraph compilation, conditional routing, and Mermaid topology export."""

from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

from app.investigations.agents import InvestigationAgents
from app.investigations.state import InvestigationState

INVESTIGATION_GRAPH_MERMAID = """flowchart TD
    START([START]) --> context_loader[Incident Context Loader]
    context_loader --> triage_agent[Triage Agent]
    triage_agent --> investigation_planner[Investigation Planner]
    investigation_planner --> metrics_agent[Metrics Analysis Agent]
    investigation_planner --> log_agent[Log Analysis Agent]
    investigation_planner --> trace_agent[Trace Analysis Agent]
    metrics_agent --> findings_aggregator[Findings Aggregator]
    log_agent --> findings_aggregator
    trace_agent --> findings_aggregator
    findings_aggregator --> rca_agent[Root Cause Analysis Agent]
    rca_agent --> critic_agent[Critic / Verification Agent]
    critic_agent -->|ACCEPT / INSUFFICIENT_EVIDENCE / FAILED| finalize_report[Report Generator]
    critic_agent -->|INVESTIGATE_MORE| investigation_planner
    finalize_report --> END([END])"""


def _route_after_context(state: InvestigationState) -> str:
    if state.get("investigation_status") == "FAILED":
        return "finalize_report"
    return "triage_agent"


def _route_after_triage(state: InvestigationState) -> str:
    if state.get("investigation_status") == "FAILED":
        return "finalize_report"
    return "investigation_planner"


def _route_after_aggregator(state: InvestigationState) -> str:
    if state.get("investigation_status") == "FAILED":
        return "finalize_report"
    return "rca_agent"


def _route_after_critic(state: InvestigationState) -> str:
    verdict = state.get("critic_verdict") or {}
    decision = str(verdict.get("decision", "FAILED"))
    if decision == "INVESTIGATE_MORE":
        loops = int(state.get("critic_loops", 0))
        max_loops = int(state.get("max_critic_loops", 1))
        if loops <= max_loops:
            return "investigation_planner"
    return "finalize_report"


def build_investigation_graph(
    agents: InvestigationAgents,
    *,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
) -> Any:
    """Construct and compile the Phase 05 LangGraph multi-agent workflow."""
    builder = StateGraph(InvestigationState)

    builder.add_node("context_loader", agents.context_loader)
    builder.add_node("triage_agent", agents.triage_agent)
    builder.add_node("investigation_planner", agents.investigation_planner)
    builder.add_node("metrics_agent", agents.metrics_agent)
    builder.add_node("log_agent", agents.log_agent)
    builder.add_node("trace_agent", agents.trace_agent)
    builder.add_node("findings_aggregator", agents.findings_aggregator)
    builder.add_node("rca_agent", agents.rca_agent)
    builder.add_node("critic_agent", agents.critic_agent)
    builder.add_node("finalize_report", agents.finalize_report)

    builder.add_edge(START, "context_loader")
    builder.add_conditional_edges(
        "context_loader",
        _route_after_context,
        {"triage_agent": "triage_agent", "finalize_report": "finalize_report"},
    )
    builder.add_conditional_edges(
        "triage_agent",
        _route_after_triage,
        {"investigation_planner": "investigation_planner", "finalize_report": "finalize_report"},
    )

    # Parallel fan-out across Metrics, Logs, and Traces analysis agents
    builder.add_edge("investigation_planner", "metrics_agent")
    builder.add_edge("investigation_planner", "log_agent")
    builder.add_edge("investigation_planner", "trace_agent")

    # Synchronize parallel specialist findings into aggregator
    builder.add_edge(["metrics_agent", "log_agent", "trace_agent"], "findings_aggregator")

    builder.add_conditional_edges(
        "findings_aggregator",
        _route_after_aggregator,
        {"rca_agent": "rca_agent", "finalize_report": "finalize_report"},
    )
    builder.add_edge("rca_agent", "critic_agent")
    builder.add_conditional_edges(
        "critic_agent",
        _route_after_critic,
        {"investigation_planner": "investigation_planner", "finalize_report": "finalize_report"},
    )
    builder.add_edge("finalize_report", END)

    return builder.compile(checkpointer=checkpointer)
