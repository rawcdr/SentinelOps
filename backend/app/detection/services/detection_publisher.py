"""Publishes DetectionSignals, CorrelatedIncidentCandidates, and detector errors to NATS."""

from collections import deque
from datetime import UTC, datetime
from typing import Literal, Protocol

from nats.js.api import RetentionPolicy, StorageType, StreamConfig
from nats.js.errors import NotFoundError

from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.telemetry.messaging.nats_client import NatsJetStreamManager

SUBJECT_DETECTION_SIGNALS = "detection.signals"
SUBJECT_DETECTION_CANDIDATES = "detection.candidates"
SUBJECT_DETECTION_ERRORS = "detection.errors"
DETECTION_STREAM_NAME = "SENTINELOPS_DETECTION"


class DetectionPublisher(Protocol):
    """Transport-agnostic detection output publisher contract."""

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        """Return active transport mode."""

    async def publish_signal(self, signal: DetectionSignal) -> None:
        """Publish a DetectionSignal."""

    async def publish_candidate(self, candidate: CorrelatedIncidentCandidate) -> None:
        """Publish a CorrelatedIncidentCandidate."""

    async def publish_error(self, error_reason: str, event_id: str) -> None:
        """Quarantine a detector error."""


class InMemoryDetectionPublisher:
    """Bounded in-memory detection publisher for Docker-free tests and fallback."""

    def __init__(self, *, max_items: int = 2000) -> None:
        self.signals: deque[DetectionSignal] = deque(maxlen=max_items)
        self.candidates: deque[CorrelatedIncidentCandidate] = deque(maxlen=max_items)
        self.errors: deque[dict[str, str]] = deque(maxlen=max_items)

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        return "in_memory_fallback"

    async def publish_signal(self, signal: DetectionSignal) -> None:
        self.signals.append(signal)

    async def publish_candidate(self, candidate: CorrelatedIncidentCandidate) -> None:
        self.candidates.append(candidate)

    async def publish_error(self, error_reason: str, event_id: str) -> None:
        self.errors.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "event_id": event_id,
                "reason": error_reason,
            }
        )


class NatsDetectionPublisher:
    """Publishes Phase 03 signals and candidates onto durable SENTINELOPS_DETECTION stream."""

    def __init__(self, manager: NatsJetStreamManager, stream_name: str = DETECTION_STREAM_NAME) -> None:
        self.manager = manager
        self.stream_name = stream_name
        self._stream_ready = False

    @property
    def transport_mode(self) -> Literal["nats_jetstream", "in_memory_fallback"]:
        return "nats_jetstream"

    async def ensure_stream(self) -> None:
        """Ensure SENTINELOPS_DETECTION stream exists for detection.* subjects."""
        if self._stream_ready:
            return
        if not self.manager.is_connected:
            await self.manager.connect()
        cfg = StreamConfig(
            name=self.stream_name,
            subjects=[
                SUBJECT_DETECTION_SIGNALS,
                SUBJECT_DETECTION_CANDIDATES,
                SUBJECT_DETECTION_ERRORS,
            ],
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=128 * 1024 * 1024,
            duplicate_window=120.0,
        )
        try:
            await self.manager.jetstream.stream_info(self.stream_name)
            await self.manager.jetstream.update_stream(cfg)
        except NotFoundError:
            await self.manager.jetstream.add_stream(cfg)
        self._stream_ready = True

    async def publish_signal(self, signal: DetectionSignal) -> None:
        await self.ensure_stream()
        await self.manager.jetstream.publish(
            SUBJECT_DETECTION_SIGNALS,
            signal.model_dump_json().encode("utf-8"),
            headers={"Nats-Msg-Id": signal.signal_id},
        )

    async def publish_candidate(self, candidate: CorrelatedIncidentCandidate) -> None:
        await self.ensure_stream()
        await self.manager.jetstream.publish(
            SUBJECT_DETECTION_CANDIDATES,
            candidate.model_dump_json().encode("utf-8"),
            headers={
                "Nats-Msg-Id": (f"{candidate.candidate_id}:{len(candidate.detection_signals)}:{candidate.severity}")
            },
        )

    async def publish_error(self, error_reason: str, event_id: str) -> None:
        await self.ensure_stream()
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_id": event_id,
            "reason": error_reason,
        }
        import json

        await self.manager.jetstream.publish(
            SUBJECT_DETECTION_ERRORS,
            json.dumps(payload).encode("utf-8"),
        )
