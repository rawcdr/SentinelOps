"""Lifecycle-managed TelemetryService binding FastAPI routes to ingestion & NATS."""

from contextlib import suppress
from datetime import UTC, datetime
from typing import Literal

from app.config.settings import Settings
from app.data.registry.dataset_registry import DatasetRegistry
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.ingestion.auth import SlidingWindowRateLimiter
from app.telemetry.ingestion.pipeline import IngestionPipeline
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.publishers.event_publisher import (
    EventPublisher,
    InMemoryEventPublisher,
    NatsEventPublisher,
)
from app.telemetry.replay.engine import HistoricalReplayEngine
from app.telemetry.schemas.ingestion_dto import IngestionHealthResponse, IngestionStatsResponse


class TelemetryService:
    """Coordinates ingestion pipeline, transport lifecycle, rate limiting, and replay."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.nats_manager: NatsJetStreamManager | None = None
        self.publisher: EventPublisher
        if settings.nats_enabled:
            self.nats_manager = NatsJetStreamManager(
                nats_url=settings.nats_url,
                stream_name=settings.nats_stream_name,
                dlq_stream_name=settings.nats_dlq_stream_name,
                connect_timeout_s=settings.nats_connect_timeout_s,
            )
            self.publisher = NatsEventPublisher(self.nats_manager)
        else:
            self.publisher = InMemoryEventPublisher(
                max_buffer_size=settings.in_memory_buffer_limit,
                dedup_window_size=settings.idempotency_cache_size,
            )

        self.idempotency = BoundedIdempotencyStore(max_size=settings.idempotency_cache_size)
        self.enricher = DeterministicEventEnricher(environment=settings.app_env)
        self.pipeline = IngestionPipeline(
            publisher=self.publisher,
            enricher=self.enricher,
            idempotency_store=self.idempotency,
            max_batch_size=settings.ingestion_max_batch_size,
        )
        self.rate_limiter = SlidingWindowRateLimiter(max_rpm=settings.ingestion_rate_limit_rpm)
        self.replay_engine = HistoricalReplayEngine(
            registry=DatasetRegistry(settings.resolved_peripherals_dir),
            pipeline=self.pipeline,
            max_rate_rps=settings.replay_max_rate_rps,
        )

    async def startup(self) -> None:
        """Connect to NATS JetStream if enabled; degrade safely to bounded in-memory if unavailable."""
        if self.nats_manager is not None:
            with suppress(Exception):
                await self.nats_manager.connect()

    async def shutdown(self) -> None:
        """Stop active replays and drain transport connections cleanly."""
        await self.replay_engine.stop_all()
        await self.publisher.close()

    def get_health(self) -> IngestionHealthResponse:
        """Return ingestion gateway and NATS transport health."""
        breaker_state = self.nats_manager.breaker.state if self.nats_manager else "not_applicable"
        nats_ok = self.publisher.is_connected and self.publisher.transport_mode == "nats_jetstream"
        overall: Literal["ok", "degraded"] = "ok" if self.publisher.is_connected else "degraded"
        if not self.settings.nats_enabled:
            overall = "ok"
        return IngestionHealthResponse(
            status=overall,
            transport_mode=self.publisher.transport_mode,
            nats_connected=nats_ok,
            circuit_breaker_state=breaker_state,
            checked_at=datetime.now(UTC),
        )

    def get_statistics(self) -> IngestionStatsResponse:
        """Return cumulative ingestion and replay statistics."""
        return self.pipeline.snapshot_stats(active_replays=self.replay_engine.active_count())
