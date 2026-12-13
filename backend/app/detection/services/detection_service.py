"""Lifecycle-managed DetectionService exposed to FastAPI routes."""

from datetime import UTC, datetime

from app.config.settings import Settings
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.services.detection_publisher import (
    DetectionPublisher,
    InMemoryDetectionPublisher,
    NatsDetectionPublisher,
)
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.schemas.envelope import TelemetryEnvelope


class DetectionService:
    """Manages DetectionEngine and detection output publication lifecycle."""

    def __init__(self, settings: Settings, nats_manager: NatsJetStreamManager | None = None) -> None:
        self.settings = settings
        self.engine = DetectionEngine()
        self.nats_manager = nats_manager
        self.publisher: DetectionPublisher = (
            NatsDetectionPublisher(nats_manager)
            if (settings.nats_enabled and nats_manager is not None)
            else InMemoryDetectionPublisher()
        )

    async def evaluate_and_publish(self, envelopes: list[TelemetryEnvelope]) -> dict[str, int]:
        """Run deterministic detection + correlation on a batch and publish outputs."""
        sig_count = 0
        cand_count = 0
        err_count = 0
        for env in envelopes:
            out = self.engine.evaluate(env)
            for sig in out.signals:
                await self.publisher.publish_signal(sig)
                sig_count += 1
            for cand in out.candidates_to_publish:
                await self.publisher.publish_candidate(cand)
                cand_count += 1
            for err in out.detector_errors:
                await self.publisher.publish_error(err, env.event_id)
                err_count += 1
        return {
            "events_evaluated": len(envelopes),
            "signals_emitted": sig_count,
            "candidates_published": cand_count,
            "detector_errors": err_count,
        }

    def health(self) -> dict[str, object]:
        """Return detection engine readiness without requiring Ollama."""
        return {
            "status": "ok",
            "transport_mode": self.publisher.transport_mode,
            "ollama_dependency": "NOT_REQUIRED",
            "enabled_rules": len(self.engine.registry.rule_registry.list_enabled_rules()),
            "ml_models_loaded": len(self.engine.registry.ml_registry.list_models()),
            "checked_at": datetime.now(UTC).isoformat(),
        }
