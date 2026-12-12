"""Publisher protocol, NATS JetStream publisher, and bounded in-memory publisher."""

from collections import deque
from typing import Literal, Protocol

from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.messaging.subjects import SUBJECT_ERRORS, SUBJECT_FOR_EVENT_TYPE
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import IngestedErrorRecord


class BackpressureError(RuntimeError):
    """Raised when a bounded buffer or queue reaches capacity."""


class EventPublisher(Protocol):
    """Transport-agnostic publisher contract."""

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        """Return active transport mode identifier."""

    @property
    def is_connected(self) -> bool:
        """Return True when underlying transport is healthy."""

    async def publish(self, envelope: TelemetryEnvelope) -> bool:
        """Publish an envelope; return False if deduplicated as duplicate."""

    async def publish_error(self, error_record: IngestedErrorRecord) -> None:
        """Quarantine an ingestion failure record."""

    async def close(self) -> None:
        """Close underlying transport gracefully."""


class InMemoryEventPublisher:
    """Bounded in-memory publisher with JetStream-equivalent deduplication and DLQ."""

    def __init__(self, *, max_buffer_size: int = 5_000, dedup_window_size: int = 10_000) -> None:
        self.max_buffer_size = max_buffer_size
        self.dedup_window_size = dedup_window_size
        self.queues: dict[str, deque[TelemetryEnvelope]] = {}
        self.dlq: deque[IngestedErrorRecord] = deque(maxlen=max_buffer_size)
        self._seen_order: deque[str] = deque()
        self._seen_ids: set[str] = set()

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        return "in_memory_fallback"

    @property
    def is_connected(self) -> bool:
        return True

    def total_buffered(self) -> int:
        """Return total messages currently buffered across subjects."""
        return sum(len(q) for q in self.queues.values())

    async def publish(self, envelope: TelemetryEnvelope) -> bool:
        if envelope.event_id in self._seen_ids:
            return False
        if self.total_buffered() >= self.max_buffer_size:
            raise BackpressureError(f"In-memory buffer full ({self.max_buffer_size} events); applying backpressure")
        subject = SUBJECT_FOR_EVENT_TYPE[envelope.event_type]
        queue = self.queues.setdefault(subject, deque())
        queue.append(envelope)

        self._seen_ids.add(envelope.event_id)
        self._seen_order.append(envelope.event_id)
        if len(self._seen_order) > self.dedup_window_size:
            evicted = self._seen_order.popleft()
            self._seen_ids.discard(evicted)
        return True

    async def publish_error(self, error_record: IngestedErrorRecord) -> None:
        self.dlq.append(error_record)

    def drain_subject(self, subject: str, *, max_items: int = 100) -> list[TelemetryEnvelope]:
        """Pop up to ``max_items`` buffered envelopes from ``subject`` for consumer processing."""
        if subject == SUBJECT_ERRORS:
            return []
        queue = self.queues.get(subject)
        if not queue:
            return []
        batch: list[TelemetryEnvelope] = []
        while queue and len(batch) < max_items:
            batch.append(queue.popleft())
        return batch

    async def close(self) -> None:
        return None


class NatsEventPublisher:
    """Publishes TelemetryEnvelope messages to NATS JetStream with safe bounded fallback."""

    def __init__(self, manager: NatsJetStreamManager) -> None:
        self.manager = manager

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        return "nats_jetstream"

    @property
    def is_connected(self) -> bool:
        return self.manager.is_connected

    async def publish(self, envelope: TelemetryEnvelope) -> bool:
        return await self.manager.publish_envelope(envelope)

    async def publish_error(self, error_record: IngestedErrorRecord) -> None:
        await self.manager.publish_error(error_record)

    async def close(self) -> None:
        await self.manager.close()
