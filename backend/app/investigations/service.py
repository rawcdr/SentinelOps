"""Investigation Service orchestrating LangGraph runs, checkpoints, and observability."""

import asyncio
import heapq
import itertools
import threading
import time
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from langchain_core.runnables import RunnableConfig
from opentelemetry import trace
from prometheus_client import Counter, Histogram
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.config.settings import Settings
from app.database.base import Base
from app.database.session import transaction_scope
from app.incidents.incident_service import IncidentService
from app.incidents.models import IncidentRecord
from app.incidents.repository import IncidentNotFoundError
from app.investigations.agents import InvestigationAgents
from app.investigations.checkpointer import SqlAlchemyCheckpointSaver, sanitize_checkpoint_state
from app.investigations.graph import INVESTIGATION_GRAPH_MERMAID, build_investigation_graph
from app.investigations.llm import InvestigationLLMProtocol, SharedOllamaClient
from app.investigations.models import AgentExecutionRecord, InvestigationRecord
from app.investigations.schemas import (
    AgentExecutionSchema,
    InvestigationCreateRequest,
    InvestigationDetail,
    InvestigationGraphResponse,
    InvestigationSummary,
    PaginatedInvestigationsResponse,
)
from app.investigations.state import InvestigationState
from app.investigations.tools import InvestigationToolBelt

INVESTIGATIONS_TOTAL = Counter(
    "sentinelops_investigations_total",
    "Total LangGraph investigations by final or active status.",
    ["status"],
)
INVESTIGATION_DURATION_SECONDS = Histogram(
    "sentinelops_investigation_duration_seconds",
    "End-to-end investigation execution duration.",
)
CRITIC_DECISIONS_TOTAL = Counter(
    "sentinelops_investigation_critic_decisions_total",
    "Critic/verification decisions recorded across investigations.",
    ["decision"],
)

TRACER = trace.get_tracer("sentinelops.investigations")


class DuplicateActiveInvestigationError(ValueError):
    """Raised when an active investigation already exists for an incident."""

    def __init__(self, incident_id: str, existing_id: str) -> None:
        self.incident_id = incident_id
        self.existing_id = existing_id
        super().__init__(f"Active investigation '{existing_id}' already running for incident '{incident_id}'")


class InvestigationNotFoundError(LookupError):
    """Raised when an investigation ID cannot be found."""


_SEVERITY_PRIORITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class InvestigationService:
    """Lifecycle manager for multi-agent LangGraph investigations bound to PostgreSQL."""

    def __init__(
        self,
        settings: Settings,
        *,
        incident_service: IncidentService,
        llm: InvestigationLLMProtocol | None = None,
    ) -> None:
        self.settings = settings
        self.incident_service = incident_service
        self.tools = InvestigationToolBelt(incident_service, max_results=settings.investigation_max_tool_results)
        self.llm: InvestigationLLMProtocol = llm or SharedOllamaClient(
            base_url=settings.ollama_base_url,
            model_name=settings.ollama_model,
            default_timeout_s=settings.ollama_timeout_s,
            num_predict=settings.ollama_num_predict,
        )
        self.checkpointer = SqlAlchemyCheckpointSaver(incident_service.session_factory)
        self.agents = InvestigationAgents(tools=self.tools, llm=self.llm, ollama_timeout_s=settings.ollama_timeout_s)
        self.graph = build_investigation_graph(self.agents, checkpointer=self.checkpointer)
        self._tasks: dict[str, asyncio.Task[InvestigationDetail]] = {}
        self._cancelled: set[str] = set()
        self._incident_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self._incident_locks_guard = threading.Lock()
        self._max_workers = max(1, int(getattr(settings, "investigation_max_concurrent_workers", 1)))
        self._active_workers = 0
        self._queue_cond = threading.Condition()
        self._pending_heap: list[tuple[int, int, str]] = []
        self._seq_counter = itertools.count()
        self.dispatch_history: list[str] = []

    def pending_queue_depth(self) -> int:
        """Return count of investigations currently waiting for an execution slot."""
        with self._queue_cond:
            return len(self._pending_heap)

    def _run_with_priority_slot(
        self,
        investigation_id: str,
        *,
        severity: str = "MEDIUM",
        focus_notes: str | None = None,
        resume_from_checkpoint: bool = False,
    ) -> InvestigationDetail:
        prio = _SEVERITY_PRIORITY.get(severity.upper(), 2)
        seq = next(self._seq_counter)
        with self._queue_cond:
            heapq.heappush(self._pending_heap, (prio, seq, investigation_id))
            while True:
                is_head = bool(self._pending_heap and self._pending_heap[0][2] == investigation_id)
                if is_head and self._active_workers < self._max_workers:
                    heapq.heappop(self._pending_heap)
                    self._active_workers += 1
                    self.dispatch_history.append(investigation_id)
                    break
                self._queue_cond.wait()
        try:
            return self.execute_investigation_sync(
                investigation_id,
                focus_notes=focus_notes,
                resume_from_checkpoint=resume_from_checkpoint,
            )
        finally:
            with self._queue_cond:
                self._active_workers = max(0, self._active_workers - 1)
                self._queue_cond.notify_all()

    def _get_incident_lock(self, incident_id: str) -> threading.Lock:
        with self._incident_locks_guard:
            return self._incident_locks[incident_id]

    def _clear_task(self, inv_id: str) -> None:
        self._tasks.pop(inv_id, None)

    def ensure_schema(self) -> None:
        """Create tables automatically when using in-memory/temp SQLite in unit tests."""
        if str(self.incident_service.engine.url).startswith("sqlite"):
            Base.metadata.create_all(self.incident_service.engine)

    def set_llm(self, llm: InvestigationLLMProtocol) -> None:
        """Swap LLM backend cleanly (primarily for testing recovery/mocks) and rebuild graph."""
        self.llm = llm
        self.agents = InvestigationAgents(tools=self.tools, llm=llm, ollama_timeout_s=self.settings.ollama_timeout_s)
        self.graph = build_investigation_graph(self.agents, checkpointer=self.checkpointer)

    def start_investigation_record(self, req: InvestigationCreateRequest) -> InvestigationSummary:
        """Validate incident, enforce active deduplication, and create PENDING record."""
        self.ensure_schema()
        try:
            detail = self.incident_service.get_incident_detail(req.incident_id)
        except IncidentNotFoundError:
            raise

        with (
            self._get_incident_lock(detail.id),
            transaction_scope(self.incident_service.session_factory) as session,
        ):
            # Acquire row lock on incident record in PostgreSQL to eliminate multi-process TOCTOU races
            session.scalar(select(IncidentRecord.id).where(IncidentRecord.id == detail.id).with_for_update())
            if not req.allow_duplicate:
                active = session.scalar(
                    select(InvestigationRecord).where(
                        InvestigationRecord.incident_id == detail.id,
                        InvestigationRecord.status.in_(["PENDING", "RUNNING", "INVESTIGATING_MORE"]),
                    )
                )
                if active is not None:
                    raise DuplicateActiveInvestigationError(detail.id, active.id)

            inv_id = str(uuid.uuid4())
            thread_id = f"inv-{inv_id}"
            now = datetime.now(UTC)
            rec = InvestigationRecord(
                id=inv_id,
                incident_id=detail.id,
                thread_id=thread_id,
                status="PENDING",
                model_used=self.llm.model_name,
                retry_count=0,
                state_snapshot={
                    "investigation_id": inv_id,
                    "incident_id": detail.id,
                    "focus_notes": req.focus_notes,
                },
                started_at=now,
            )
            session.add(rec)
            session.flush()
            INVESTIGATIONS_TOTAL.labels(status="PENDING").inc()
            return InvestigationSummary.model_validate(rec)

    async def launch_investigation(self, req: InvestigationCreateRequest) -> InvestigationSummary:
        """Create investigation record and schedule priority-ordered background execution."""
        summary = self.start_investigation_record(req)
        severity = self.incident_service.get_incident_detail(summary.incident_id).severity
        task = asyncio.create_task(
            self.run_investigation_async(summary.id, focus_notes=req.focus_notes, severity=severity)
        )
        self._tasks[summary.id] = task
        task.add_done_callback(lambda _t: self._clear_task(summary.id))
        return summary

    def execute_investigation_sync(
        self,
        investigation_id: str,
        *,
        focus_notes: str | None = None,
        resume_from_checkpoint: bool = False,
    ) -> InvestigationDetail:
        """Execute or resume a LangGraph investigation synchronously and persist full telemetry."""
        self.ensure_schema()
        t0 = time.perf_counter()
        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found")
            if investigation_id in self._cancelled:
                rec.status = "CANCELLED"
                rec.completed_at = datetime.now(UTC)
                session.flush()
                return self.get_investigation(investigation_id)
            rec.status = "RUNNING"
            thread_id = rec.thread_id
            inc_id = rec.incident_id
            prev_snapshot = dict(rec.state_snapshot or {})
            session.flush()

        config: RunnableConfig = {"configurable": {"thread_id": thread_id, "checkpoint_ns": ""}}
        with TRACER.start_as_current_span("investigation.run") as span:
            span.set_attribute("investigation.id", investigation_id)
            span.set_attribute("incident.id", inc_id)
            try:
                final_state: dict[str, Any]
                if resume_from_checkpoint:
                    snapshot = self.graph.get_state(config)
                    # If checkpoint paused mid-graph (pending next nodes), continue directly from checkpoint
                    if snapshot and getattr(snapshot, "next", ()):
                        final_state = self.graph.invoke(None, config=config)
                    else:
                        # Resume from terminal failure preserving prior tool cache & partial context
                        cached_state: InvestigationState = {
                            "investigation_id": investigation_id,
                            "incident_id": inc_id,
                            "incident_context": prev_snapshot.get("incident_context", {}),
                            "incident_severity": prev_snapshot.get("incident_severity", "MEDIUM"),
                            "affected_services": prev_snapshot.get("affected_services", []),
                            "available_evidence": prev_snapshot.get("available_evidence", []),
                            "valid_tool_evidence_ids": prev_snapshot.get("valid_tool_evidence_ids", []),
                            "tool_results_cache": prev_snapshot.get("tool_results_cache", {}),
                            "historical_comparisons": prev_snapshot.get("historical_comparisons", []),
                            "metrics_findings": {},
                            "log_findings": {},
                            "trace_findings": {},
                            "candidate_root_causes": [],
                            "selected_root_cause": None,
                            "confidence_score": 0.0,
                            "critic_verdict": None,
                            "final_report": None,
                            "error_details": None,
                            "retry_count": int(prev_snapshot.get("retry_count", 0)),
                            "critic_loops": 0,
                            "investigation_status": "RUNNING",
                            "focus_notes": focus_notes or prev_snapshot.get("focus_notes"),
                            "max_retries": self.settings.investigation_max_retries,
                            "max_critic_loops": self.settings.investigation_max_critic_loops,
                            "supporting_evidence": [],
                            "contradicting_evidence": [],
                            "unresolved_questions": [],
                            "agent_execution_history": [],
                        }
                        # Use cached_state over checkpointed tool results cleanly
                        final_state = self.graph.invoke(cached_state, config=config)
                else:
                    init_state: InvestigationState = {
                        "investigation_id": investigation_id,
                        "incident_id": inc_id,
                        "retry_count": 0,
                        "critic_loops": 0,
                        "investigation_status": "RUNNING",
                        "focus_notes": focus_notes,
                        "max_retries": self.settings.investigation_max_retries,
                        "max_critic_loops": self.settings.investigation_max_critic_loops,
                        "supporting_evidence": [],
                        "contradicting_evidence": [],
                        "unresolved_questions": [],
                        "agent_execution_history": [],
                        "valid_tool_evidence_ids": [],
                        "tool_results_cache": {},
                    }
                    final_state = self.graph.invoke(init_state, config=config)
            except Exception as exc:
                final_state = {
                    "investigation_id": investigation_id,
                    "incident_id": inc_id,
                    "investigation_status": "FAILED",
                    "error_details": f"Graph execution failed cleanly: {exc}",
                    "agent_execution_history": [],
                }

        dur_s = max(0.0, time.perf_counter() - t0)
        INVESTIGATION_DURATION_SECONDS.observe(dur_s)

        if investigation_id in self._cancelled:
            status = "CANCELLED"
            decision = "CANCELLED"
        else:
            status = str(final_state.get("investigation_status", "FAILED"))
            verdict = final_state.get("critic_verdict") or {}
            decision = str(verdict.get("decision", "FAILED" if status == "FAILED" else "INSUFFICIENT_EVIDENCE"))

        CRITIC_DECISIONS_TOTAL.labels(decision=decision).inc()
        INVESTIGATIONS_TOTAL.labels(status=status).inc()

        sanitized = sanitize_checkpoint_state(final_state)
        hist_entries: list[dict[str, Any]] = list(final_state.get("agent_execution_history", []))

        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is not None:
                rec.status = status
                rec.decision = decision
                rec.model_used = self.llm.model_name
                rec.retry_count = sum(int(e.get("retry_count", 0)) for e in hist_entries)
                rec.confidence_score = final_state.get("confidence_score")
                rec.selected_root_cause = final_state.get("selected_root_cause")
                rec.final_report = final_state.get("final_report")
                rec.state_snapshot = sanitized
                rec.error_details = final_state.get("error_details")
                rec.completed_at = datetime.now(UTC)

                existing_exec_ids = set(
                    session.scalars(
                        select(AgentExecutionRecord.id).where(AgentExecutionRecord.investigation_id == investigation_id)
                    ).all()
                )
                for entry in hist_entries:
                    exec_id = str(entry.get("id", uuid.uuid4()))
                    if exec_id in existing_exec_ids:
                        continue
                    existing_exec_ids.add(exec_id)
                    started = datetime.fromisoformat(str(entry["started_at"]))
                    ended = datetime.fromisoformat(str(entry["ended_at"]))
                    session.add(
                        AgentExecutionRecord(
                            id=exec_id,
                            investigation_id=investigation_id,
                            agent_name=str(entry["agent_name"]),
                            started_at=started,
                            ended_at=ended,
                            duration_ms=float(entry.get("duration_ms", 0.0)),
                            model_used=str(entry.get("model_used", self.llm.model_name)),
                            input_tokens=entry.get("input_tokens"),
                            output_tokens=entry.get("output_tokens"),
                            tool_calls=list(entry.get("tool_calls", [])),
                            tool_latency_ms=float(entry.get("tool_latency_ms", 0.0)),
                            retry_count=int(entry.get("retry_count", 0)),
                            status=str(entry.get("status", "SUCCESS")),
                            error_details=entry.get("error_details"),
                            evidence_ids=list(entry.get("evidence_ids", [])),
                        )
                    )
        return self.get_investigation(investigation_id)

    async def run_investigation_async(
        self,
        investigation_id: str,
        *,
        focus_notes: str | None = None,
        severity: str = "MEDIUM",
    ) -> InvestigationDetail:
        return await asyncio.to_thread(
            self._run_with_priority_slot,
            investigation_id,
            severity=severity,
            focus_notes=focus_notes,
        )

    async def resume_investigation(self, investigation_id: str) -> InvestigationSummary:
        self.get_investigation(investigation_id)
        self._cancelled.discard(investigation_id)
        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found")
            rec.status = "RUNNING"
            session.flush()
            summary = InvestigationSummary.model_validate(rec)
        task = asyncio.create_task(
            asyncio.to_thread(self.execute_investigation_sync, investigation_id, resume_from_checkpoint=True)
        )
        self._tasks[investigation_id] = task
        task.add_done_callback(lambda _t: self._clear_task(investigation_id))
        return summary

    async def wait_for_investigation(self, investigation_id: str, *, timeout_s: float = 15.0) -> InvestigationDetail:
        task = self._tasks.get(investigation_id)
        if task is not None:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout_s)
        return self.get_investigation(investigation_id)

    def cancel_investigation(self, investigation_id: str) -> InvestigationSummary:
        self._cancelled.add(investigation_id)
        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found")
            rec.status = "CANCELLED"
            rec.decision = "CANCELLED"
            rec.completed_at = datetime.now(UTC)
            session.flush()
            return InvestigationSummary.model_validate(rec)

    def list_investigations(
        self,
        *,
        incident_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedInvestigationsResponse:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            stmt = select(InvestigationRecord)
            if incident_id:
                stmt = stmt.where(InvestigationRecord.incident_id == incident_id)
            if status:
                stmt = stmt.where(InvestigationRecord.status == status)
            rows = list(session.scalars(stmt.order_by(InvestigationRecord.created_at.desc())).all())
            sliced = rows[offset : offset + limit]
            return PaginatedInvestigationsResponse(
                total=len(rows),
                count=len(sliced),
                investigations=[InvestigationSummary.model_validate(r) for r in sliced],
            )

    def get_investigation(self, investigation_id: str) -> InvestigationDetail:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found")
            return InvestigationDetail.model_validate(rec)

    def get_agent_executions(self, investigation_id: str) -> list[AgentExecutionSchema]:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            rec = session.get(InvestigationRecord, investigation_id)
            if rec is None:
                raise InvestigationNotFoundError(f"Investigation '{investigation_id}' not found")
            rows = list(
                session.scalars(
                    select(AgentExecutionRecord)
                    .where(AgentExecutionRecord.investigation_id == investigation_id)
                    .order_by(AgentExecutionRecord.started_at.asc())
                ).all()
            )
            return [AgentExecutionSchema.model_validate(r) for r in rows]

    def get_graph_info(self, investigation_id: str) -> InvestigationGraphResponse:
        detail = self.get_investigation(investigation_id)
        execs = self.get_agent_executions(investigation_id)
        cp_count = self.checkpointer.count_checkpoints(detail.thread_id)
        return InvestigationGraphResponse(
            investigation_id=detail.id,
            thread_id=detail.thread_id,
            status=detail.status,
            checkpoints_persisted=cp_count,
            nodes_executed=[e.agent_name for e in execs],
            mermaid=INVESTIGATION_GRAPH_MERMAID,
        )

    def statistics(self) -> dict[str, Any]:
        self.ensure_schema()
        by_status: dict[str, int] = {}
        total = 0
        try:
            with transaction_scope(self.incident_service.session_factory) as session:
                rows = list(session.scalars(select(InvestigationRecord)).all())
                total = len(rows)
                for r in rows:
                    by_status[r.status] = by_status.get(r.status, 0) + 1
        except SQLAlchemyError:
            pass
        return {
            "total_investigations": total,
            "by_status": by_status,
            "model_name": self.llm.model_name,
            "active_background_tasks": len(self._tasks),
        }
