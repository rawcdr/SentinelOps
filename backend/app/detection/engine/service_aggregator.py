"""Service-level & multi-signal aggregation distinguishing unavailable telemetry from healthy services."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from app.detection.schemas.signal import DetectionSignal

TelemetryHealthStatus = Literal["ANOMALOUS", "NORMAL", "UNAVAILABLE"]


@dataclass(slots=True)
class _ServiceAccumulator:
    service_name: str
    metric_observations: int = 0
    log_observations: int = 0
    trace_observations: int = 0
    signals: list[DetectionSignal] = field(default_factory=list)
    max_metric_score: float = 0.0
    max_log_score: float = 0.0
    max_trace_score: float = 0.0


@dataclass(frozen=True, slots=True)
class ServiceEvaluationSummary:
    """Service-window assessment explicitly separating UNAVAILABLE from NORMAL."""

    service_name: str
    status: TelemetryHealthStatus
    total_observations: int
    modalities_present: tuple[str, ...]
    signal_count: int
    fused_score: float
    is_anomalous: bool
    signals: tuple[DetectionSignal, ...]


class ServiceAnomalyAggregator:
    """Aggregates metric, log, and trace detections into per-service window assessments."""

    def __init__(self, *, score_threshold: float = 1.0, min_signals_to_trigger: int = 1) -> None:
        self.score_threshold = score_threshold
        self.min_signals_to_trigger = min_signals_to_trigger
        self._services: dict[str, _ServiceAccumulator] = {}

    def record_observation(self, service_name: str | None, event_type: str, *, score: float = 0.0) -> None:
        """Record that telemetry was actually observed for ``service_name``."""
        if not service_name:
            return
        acc = self._services.setdefault(service_name, _ServiceAccumulator(service_name=service_name))
        if event_type == "metric":
            acc.metric_observations += 1
            acc.max_metric_score = max(acc.max_metric_score, score)
        elif event_type == "log":
            acc.log_observations += 1
            acc.max_log_score = max(acc.max_log_score, score)
        elif event_type == "trace":
            acc.trace_observations += 1
            acc.max_trace_score = max(acc.max_trace_score, score)

    def record_signal(self, signal: DetectionSignal, *, normalized_score: float | None = None) -> None:
        """Attach an emitted DetectionSignal to its service window."""
        svc = signal.service_name or signal.resource_id or signal.host
        if not svc:
            return
        acc = self._services.setdefault(svc, _ServiceAccumulator(service_name=svc))
        acc.signals.append(signal)
        ratio = normalized_score
        if ratio is None:
            if signal.threshold and signal.threshold > 0 and signal.observed_value is not None:
                ratio = abs(signal.observed_value) / max(signal.threshold, 1e-6)
            else:
                ratio = 1.0 + signal.confidence
        if signal.detector_type == "log":
            acc.max_log_score = max(acc.max_log_score, ratio)
        elif signal.detector_type == "trace":
            acc.max_trace_score = max(acc.max_trace_score, ratio)
        else:
            acc.max_metric_score = max(acc.max_metric_score, ratio)

    def finalize_service(self, service_name: str) -> ServiceEvaluationSummary:
        """Summarize service state; return UNAVAILABLE (not NORMAL) if zero telemetry seen."""
        acc = self._services.get(service_name)
        if acc is None or (acc.metric_observations + acc.log_observations + acc.trace_observations) == 0:
            return ServiceEvaluationSummary(
                service_name=service_name,
                status="UNAVAILABLE",
                total_observations=0,
                modalities_present=(),
                signal_count=0,
                fused_score=0.0,
                is_anomalous=False,
                signals=(),
            )

        modalities: list[str] = []
        if acc.metric_observations > 0:
            modalities.append("metrics")
        if acc.log_observations > 0:
            modalities.append("logs")
        if acc.trace_observations > 0:
            modalities.append("traces")

        signal_modalities = sum(
            1 for s in (acc.max_metric_score, acc.max_log_score, acc.max_trace_score) if s >= self.score_threshold
        )
        peak = max(acc.max_metric_score, acc.max_log_score, acc.max_trace_score)
        # Multi-signal reinforcement boosts confidence/score only when >=1 modality triggers
        fused = round(peak + (0.25 * max(0, signal_modalities - 1)), 4)
        is_anom = len(acc.signals) >= self.min_signals_to_trigger and fused >= self.score_threshold
        status: TelemetryHealthStatus = "ANOMALOUS" if is_anom else "NORMAL"
        return ServiceEvaluationSummary(
            service_name=service_name,
            status=status,
            total_observations=acc.metric_observations + acc.log_observations + acc.trace_observations,
            modalities_present=tuple(modalities),
            signal_count=len(acc.signals),
            fused_score=fused,
            is_anomalous=is_anom,
            signals=tuple(acc.signals),
        )
