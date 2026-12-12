"""Controlled historical dataset replay streaming through the live ingestion pipeline."""

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

import structlog

from app.data.registry.dataset_registry import DatasetRegistry
from app.telemetry.ingestion.pipeline import IngestionPipeline
from app.telemetry.schemas.ingestion_dto import ReplayStartRequest, ReplayStatusResponse

logger = structlog.get_logger(__name__)


@dataclass(slots=True)
class _ReplayRunState:
    replay_run_id: str
    request: ReplayStartRequest
    status: Literal["running", "paused", "stopped", "completed", "failed"] = "running"
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    records_read: int = 0
    records_published: int = 0
    records_duplicated: int = 0
    records_failed: int = 0
    records_skipped: int = 0
    error: str | None = None
    pause_event: asyncio.Event = field(default_factory=asyncio.Event)
    stop_requested: bool = False
    task: asyncio.Task[None] | None = None

    def to_response(self) -> ReplayStatusResponse:
        return ReplayStatusResponse(
            replay_run_id=self.replay_run_id,
            dataset_id=self.request.dataset_id,
            modality=self.request.modality,
            case_id=self.request.case_id,
            status=self.status,
            started_at=self.started_at,
            finished_at=self.finished_at,
            limit=self.request.limit,
            batch_size=self.request.batch_size,
            rate_limit_rps=self.request.rate_limit_rps,
            playback_mode=self.request.playback_mode,
            records_read=self.records_read,
            records_published=self.records_published,
            records_duplicated=self.records_duplicated,
            records_failed=self.records_failed,
            records_skipped=self.records_skipped,
            error=self.error,
        )


class HistoricalReplayEngine:
    """Streams Phase 01 adapter records through IngestionPipeline under rate and batch controls."""

    def __init__(
        self,
        *,
        registry: DatasetRegistry,
        pipeline: IngestionPipeline,
        max_rate_rps: float = 500.0,
    ) -> None:
        self.registry = registry
        self.pipeline = pipeline
        self.max_rate_rps = max_rate_rps
        self._runs: dict[str, _ReplayRunState] = {}

    def active_count(self) -> int:
        """Return count of currently active (running or paused) replay jobs."""
        return sum(1 for r in self._runs.values() if r.status in {"running", "paused"})

    def get_status(self, replay_run_id: str) -> ReplayStatusResponse | None:
        """Return status of ``replay_run_id`` if tracked."""
        state = self._runs.get(replay_run_id)
        return state.to_response() if state else None

    async def start_replay(self, req: ReplayStartRequest) -> ReplayStatusResponse:
        """Start an explicit asynchronous replay run and emit an audit log."""
        if req.rate_limit_rps > self.max_rate_rps:
            req = req.model_copy(update={"rate_limit_rps": self.max_rate_rps})

        adapter = self.registry.get_adapter(req.dataset_id)
        if adapter.modality_availability.get(req.modality) == "NOT_AVAILABLE":
            raise ValueError(f"{req.dataset_id} does not support modality={req.modality}")

        run_id = f"replay-{uuid.uuid4().hex[:12]}"
        state = _ReplayRunState(replay_run_id=run_id, request=req)
        state.pause_event.set()
        self._runs[run_id] = state
        logger.info(
            "replay_started",
            replay_run_id=run_id,
            dataset_id=req.dataset_id,
            modality=req.modality,
            case_id=req.case_id,
            limit=req.limit,
            rate_limit_rps=req.rate_limit_rps,
        )
        state.task = asyncio.create_task(self._execute_run(state))
        return state.to_response()

    async def run_blocking(self, req: ReplayStartRequest) -> ReplayStatusResponse:
        """Execute a replay run inline and await completion (used by CLI and benchmarks)."""
        state = await self.start_replay(req)
        run_obj = self._runs[state.replay_run_id]
        if run_obj.task is not None:
            await run_obj.task
        return run_obj.to_response()

    def pause(self, replay_run_id: str) -> ReplayStatusResponse | None:
        """Pause an active replay run."""
        state = self._runs.get(replay_run_id)
        if state and state.status == "running":
            state.pause_event.clear()
            state.status = "paused"
            logger.info("replay_paused", replay_run_id=replay_run_id)
        return state.to_response() if state else None

    def resume(self, replay_run_id: str) -> ReplayStatusResponse | None:
        """Resume a paused replay run."""
        state = self._runs.get(replay_run_id)
        if state and state.status == "paused":
            state.status = "running"
            state.pause_event.set()
            logger.info("replay_resumed", replay_run_id=replay_run_id)
        return state.to_response() if state else None

    async def stop(self, replay_run_id: str) -> ReplayStatusResponse | None:
        """Stop an active replay run gracefully."""
        state = self._runs.get(replay_run_id)
        if state and state.status in {"running", "paused"}:
            state.stop_requested = True
            state.pause_event.set()
            if state.task is not None:
                await state.task
            logger.info("replay_stopped", replay_run_id=replay_run_id)
        return state.to_response() if state else None

    async def stop_all(self) -> None:
        """Gracefully stop all running replay tasks on shutdown."""
        for run_id, state in list(self._runs.items()):
            if state.status in {"running", "paused"}:
                await self.stop(run_id)

    async def _execute_run(self, state: _ReplayRunState) -> None:
        req = state.request
        adapter = self.registry.get_adapter(req.dataset_id)
        batch_interval = req.batch_size / max(req.rate_limit_rps, 1.0)
        batch_counter = 0
        prev_ts: datetime | None = None

        try:
            iterator = adapter.iter_records(
                req.modality,
                limit=req.limit,
                case_id=req.case_id,
            )
            for record in iterator:
                await state.pause_event.wait()
                if state.stop_requested:
                    state.status = "stopped"
                    break

                state.records_read += 1
                rec_ts = getattr(record, "timestamp", None)
                if req.playback_mode == "preserve_timestamps" and isinstance(rec_ts, datetime) and prev_ts is not None:
                    delta_s = min(1.0, max(0.0, (rec_ts - prev_ts).total_seconds()))
                    if delta_s > 0.0:
                        await asyncio.sleep(delta_s)
                if isinstance(rec_ts, datetime):
                    prev_ts = rec_ts

                try:
                    pub, dup, _ = await self.pipeline.ingest_canonical_record(
                        record,
                        source_type="historical_replay",
                        source=req.dataset_id,
                        correlation_id=state.replay_run_id,
                        replay_run_id=state.replay_run_id,
                    )
                    if dup:
                        state.records_duplicated += 1
                    elif pub:
                        state.records_published += 1
                except Exception as exc:
                    state.records_failed += 1
                    logger.warning(
                        "replay_record_failed",
                        replay_run_id=state.replay_run_id,
                        error=str(exc),
                    )

                batch_counter += 1
                if batch_counter >= req.batch_size:
                    batch_counter = 0
                    await asyncio.sleep(batch_interval)
            else:
                state.status = "completed"
        except Exception as exc:
            state.status = "failed"
            state.error = str(exc)
            logger.error("replay_failed", replay_run_id=state.replay_run_id, error=str(exc))
        finally:
            state.finished_at = datetime.now(UTC)
            logger.info(
                "replay_finished",
                replay_run_id=state.replay_run_id,
                status=state.status,
                records_read=state.records_read,
                records_published=state.records_published,
            )
