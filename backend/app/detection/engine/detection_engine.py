"""High-level DetectionEngine retaining bounded signal/candidate history and stats."""

from collections import deque
from dataclasses import dataclass

from app.detection.correlation.correlation_engine import CorrelationEngine
from app.detection.correlation.service_graph import ServiceDependencyGraph
from app.detection.engine.detection_pipeline import DetectionOutput, DetectionPipeline
from app.detection.engine.detector_registry import DetectorRegistry
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.config import DetectorSuiteConfig
from app.detection.schemas.signal import DetectionSignal
from app.telemetry.schemas.envelope import TelemetryEnvelope


@dataclass(slots=True)
class DetectionStats:
    """Cumulative operational counters for the Phase 03 detection engine."""

    events_processed: int = 0
    signals_emitted: int = 0
    candidates_published: int = 0
    duplicate_candidates_suppressed: int = 0
    detector_failures: int = 0


class DetectionEngine:
    """Coordinates DetectorRegistry, DetectionPipeline, and bounded history buffers."""

    def __init__(
        self,
        *,
        config: DetectorSuiteConfig | None = None,
        enable_statistical: bool = True,
        enable_ml: bool = True,
        history_size: int = 1000,
    ) -> None:
        self.registry = DetectorRegistry(
            config=config,
            enable_statistical=enable_statistical,
            enable_ml=enable_ml,
        )
        self.graph = ServiceDependencyGraph(self.registry.config.service_graph)
        self.correlation = CorrelationEngine(
            window_seconds=self.registry.config.correlation_window_seconds,
            cooldown_seconds=self.registry.config.candidate_cooldown_seconds,
            service_graph=self.graph,
        )
        self.pipeline = DetectionPipeline(registry=self.registry, correlation=self.correlation)
        self.stats = DetectionStats()
        self._recent_signals: deque[DetectionSignal] = deque(maxlen=history_size)

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionOutput:
        """Process one TelemetryEnvelope and record bounded output history."""
        out = self.pipeline.process_envelope(envelope)
        self.stats.events_processed += 1
        self.stats.signals_emitted += len(out.signals)
        self.stats.candidates_published += len(out.candidates_to_publish)
        self.stats.detector_failures += len(out.detector_errors)
        self.stats.duplicate_candidates_suppressed = self.correlation.duplicate_updates_suppressed
        for sig in out.signals:
            self._recent_signals.append(sig)
        return out

    def list_signals(self) -> list[DetectionSignal]:
        """Return recent detection signals newest-first."""
        return list(reversed(self._recent_signals))

    def list_candidates(self) -> list[CorrelatedIncidentCandidate]:
        """Return active and expired incident candidates newest-first."""
        return self.correlation.store.list_all()
