"""Deterministic detection and correlation pipeline with fault isolation."""

from dataclasses import dataclass, field

from prometheus_client import Counter, Histogram

from app.detection.correlation.correlation_engine import CorrelationEngine
from app.detection.engine.detector_registry import DetectorRegistry
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.telemetry.schemas.envelope import TelemetryEnvelope

DETECTION_SIGNALS_TOTAL = Counter(
    "sentinelops_detection_signals_total",
    "Total anomaly detection signals emitted.",
    ["detector_type", "severity"],
)
DETECTION_CANDIDATES_TOTAL = Counter(
    "sentinelops_detection_candidates_total",
    "Total correlated incident candidates created or materially updated.",
    ["severity"],
)
DETECTION_ERRORS_TOTAL = Counter(
    "sentinelops_detection_errors_total",
    "Total isolated detector failures quarantined without stopping ingestion.",
)
CORRELATION_DURATION_SECONDS = Histogram(
    "sentinelops_detection_correlation_duration_seconds",
    "Time spent correlating detection signals into incident candidates.",
)


@dataclass(slots=True)
class DetectionOutput:
    """Result of evaluating one TelemetryEnvelope through detection and correlation."""

    signals: list[DetectionSignal] = field(default_factory=list)
    candidates_to_publish: list[CorrelatedIncidentCandidate] = field(default_factory=list)
    detector_errors: list[str] = field(default_factory=list)


class DetectionPipeline:
    """Runs isolated detectors on TelemetryEnvelope and correlates resulting signals."""

    def __init__(
        self,
        *,
        registry: DetectorRegistry,
        correlation: CorrelationEngine,
    ) -> None:
        self.registry = registry
        self.correlation = correlation

    def process_envelope(self, envelope: TelemetryEnvelope) -> DetectionOutput:
        """Evaluate all relevant detectors and correlate emitted signals."""
        output = DetectionOutput()
        evaluators: list[tuple[str, object]] = []

        for rule in self.registry.rule_registry.list_enabled_rules():
            evaluators.append((rule.config.rule_id, rule))

        if envelope.event_type == "metric":
            if self.registry.enable_statistical:
                evaluators.extend(
                    [
                        (self.registry.zscore.detector_id, self.registry.zscore),
                        (self.registry.ewma.detector_id, self.registry.ewma),
                        (self.registry.page_hinkley.detector_id, self.registry.page_hinkley),
                    ]
                )
            if self.registry.enable_ml:
                for model_info in self.registry.ml_registry.list_models():
                    model = self.registry.ml_registry.get(str(model_info["name"]))
                    if model is not None and model.is_fitted:
                        evaluators.append((model.detector_id, model))
        elif envelope.event_type == "log":
            evaluators.append((self.registry.log_detector.detector_id, self.registry.log_detector))
        elif envelope.event_type == "trace":
            evaluators.append((self.registry.trace_detector.detector_id, self.registry.trace_detector))

        for det_name, detector in evaluators:
            try:
                sig = detector.evaluate(envelope)  # type: ignore[attr-defined]
            except Exception as exc:
                DETECTION_ERRORS_TOTAL.inc()
                output.detector_errors.append(f"{det_name}: {exc}")
                continue
            if sig is not None:
                DETECTION_SIGNALS_TOTAL.labels(detector_type=sig.detector_type, severity=sig.severity).inc()
                output.signals.append(sig)
                with CORRELATION_DURATION_SECONDS.time():
                    cand, should_pub = self.correlation.process_signal(sig)
                if should_pub:
                    DETECTION_CANDIDATES_TOTAL.labels(severity=cand.severity).inc()
                    output.candidates_to_publish.append(cand)

        return output
