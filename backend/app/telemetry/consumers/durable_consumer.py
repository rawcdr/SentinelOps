"""Durable JetStream consumer with explicit acks, bounded retries, and DLQ quarantine."""

import json
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime

from nats.errors import TimeoutError as NatsTimeoutError
from nats.js.api import AckPolicy, ConsumerConfig, DeliverPolicy
from pydantic import ValidationError

from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.messaging.subjects import TELEMETRY_SUBJECTS
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import IngestedErrorRecord


@dataclass(slots=True)
class ConsumerStats:
    """Counters tracking durable consumer behavior and recovery."""

    consumed: int = 0
    duplicates_skipped: int = 0
    retries: int = 0
    dlq_quarantined: int = 0
    handler_failures: int = 0


MessageHandler = Callable[[TelemetryEnvelope], Awaitable[None]]


class DurableTelemetryConsumer:
    """Pull-based durable NATS JetStream consumer designed for at-least-once delivery."""

    def __init__(
        self,
        manager: NatsJetStreamManager,
        handler: MessageHandler,
        *,
        durable_name: str = "sentinelops-telemetry-consumer",
        filter_subject: str = "telemetry.*",
        max_deliver: int = 3,
        ack_wait_s: float = 10.0,
        deliver_policy: DeliverPolicy = DeliverPolicy.ALL,
        opt_start_seq: int | None = None,
        idempotency_store: BoundedIdempotencyStore | None = None,
    ) -> None:
        self.manager = manager
        self.handler = handler
        self.durable_name = durable_name
        self.filter_subject = filter_subject
        self.max_deliver = max_deliver
        self.ack_wait_s = ack_wait_s
        self.deliver_policy = deliver_policy
        self.opt_start_seq = opt_start_seq
        self.idempotency = idempotency_store or BoundedIdempotencyStore()
        self.stats = ConsumerStats()
        self._running = False
        self._sub: object | None = None

    async def _ensure_pull_sub(self) -> object:
        if self._sub is not None:
            return self._sub
        if not self.manager.is_connected:
            await self.manager.connect()
        cfg = ConsumerConfig(
            durable_name=self.durable_name,
            ack_policy=AckPolicy.EXPLICIT,
            max_deliver=self.max_deliver,
            ack_wait=self.ack_wait_s,
            deliver_policy=self.deliver_policy,
            opt_start_seq=self.opt_start_seq,
            filter_subject=self.filter_subject,
        )
        self._sub = await self.manager.jetstream.pull_subscribe(
            self.filter_subject,
            durable=self.durable_name,
            stream=self.manager.stream_name,
            config=cfg,
        )
        return self._sub

    async def close(self) -> None:
        """Unsubscribe active pull subscription before closing connection."""
        if self._sub is not None:
            with suppress(Exception):
                await self._sub.unsubscribe()  # type: ignore[attr-defined]
            self._sub = None

    async def process_once(self, *, batch_size: int = 50, timeout_s: float = 0.5) -> int:
        """Fetch and process up to ``batch_size`` messages once; returns handled count."""
        sub = await self._ensure_pull_sub()
        try:
            msgs = await sub.fetch(batch=batch_size, timeout=timeout_s)  # type: ignore[attr-defined]
        except NatsTimeoutError:
            return 0

        handled = 0
        for msg in msgs:
            handled += 1
            num_delivered = getattr(getattr(msg, "metadata", None), "num_delivered", 1) or 1
            try:
                raw_obj = json.loads(msg.data.decode("utf-8"))
                envelope = TelemetryEnvelope.model_validate(raw_obj)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
                self.stats.dlq_quarantined += 1
                await self.manager.publish_error(
                    IngestedErrorRecord(
                        error_id=f"dlq-decode-{datetime.now(UTC).timestamp()}",
                        occurred_at=datetime.now(UTC),
                        source="durable_consumer",
                        event_type="unknown",
                        reason=f"Malformed envelope: {exc}",
                        raw_snippet={"subject": msg.subject},
                    )
                )
                await msg.term()
                continue

            if self.idempotency.seen(envelope.event_id):
                self.stats.duplicates_skipped += 1
                await msg.ack()
                continue

            try:
                await self.handler(envelope)
            except Exception as exc:
                self.stats.handler_failures += 1
                if num_delivered < self.max_deliver:
                    self.stats.retries += 1
                    await msg.nak(delay=min(1.0, 0.05 * (2 ** (num_delivered - 1))))
                else:
                    self.stats.dlq_quarantined += 1
                    await self.manager.publish_error(
                        IngestedErrorRecord(
                            error_id=f"dlq-{envelope.event_id}",
                            occurred_at=datetime.now(UTC),
                            source=envelope.source,
                            event_type=envelope.event_type,
                            reason=f"Exceeded max_deliver ({self.max_deliver}): {exc}",
                            correlation_id=envelope.correlation_id,
                            replay_run_id=envelope.replay_run_id,
                        )
                    )
                    await msg.term()
                continue

            self.idempotency.mark_processed(envelope.event_id)
            self.stats.consumed += 1
            await msg.ack()
        return handled

    def stop(self) -> None:
        """Signal loop termination for graceful shutdown."""
        self._running = False


__all__ = ["ConsumerStats", "DurableTelemetryConsumer", "TELEMETRY_SUBJECTS"]
