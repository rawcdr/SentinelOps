"""Durable NATS consumer connecting telemetry.* streams to DetectionEngine."""

from nats.js.api import DeliverPolicy

from app.detection.engine.detection_engine import DetectionEngine
from app.detection.services.detection_publisher import DetectionPublisher
from app.telemetry.consumers.durable_consumer import DurableTelemetryConsumer
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.schemas.envelope import TelemetryEnvelope


class DetectionTelemetryConsumer:
    """Consumes telemetry.{logs,metrics,traces} durably and publishes detection outputs."""

    def __init__(
        self,
        *,
        nats_manager: NatsJetStreamManager,
        engine: DetectionEngine,
        publisher: DetectionPublisher,
        durable_name: str = "sentinelops-detection-engine",
        filter_subject: str = "telemetry.*",
        deliver_policy: DeliverPolicy = DeliverPolicy.ALL,
        opt_start_seq: int | None = None,
        idempotency_store: BoundedIdempotencyStore | None = None,
    ) -> None:
        self.engine = engine
        self.publisher = publisher
        self.consumer = DurableTelemetryConsumer(
            nats_manager,
            self._handle_envelope,
            durable_name=durable_name,
            filter_subject=filter_subject,
            max_deliver=3,
            deliver_policy=deliver_policy,
            opt_start_seq=opt_start_seq,
            idempotency_store=idempotency_store,
        )

    async def _handle_envelope(self, envelope: TelemetryEnvelope) -> None:
        out = self.engine.evaluate(envelope)
        for sig in out.signals:
            await self.publisher.publish_signal(sig)
        for cand in out.candidates_to_publish:
            await self.publisher.publish_candidate(cand)
        for err in out.detector_errors:
            await self.publisher.publish_error(err, envelope.event_id)

    async def process_once(self, *, batch_size: int = 100, timeout_s: float = 0.5) -> int:
        """Consume up to ``batch_size`` telemetry envelopes once."""
        return await self.consumer.process_once(batch_size=batch_size, timeout_s=timeout_s)

    async def close(self) -> None:
        """Close underlying NATS pull subscription cleanly."""
        await self.consumer.close()
