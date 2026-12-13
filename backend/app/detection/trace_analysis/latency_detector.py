"""Trace-based slow-span, failed-span, and service latency anomaly detector."""

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.trace_analysis.service_latency import ServiceLatencyTracker
from app.detection.trace_analysis.span_analyzer import SpanAnalyzer
from app.telemetry.schemas.envelope import TelemetryEnvelope


class TraceLatencyDetector:
    """Detects slow spans, failed spans, and baseline latency violations in traces."""

    detector_id = "trace_span_analyzer"
    version = "1.0.0"

    def __init__(
        self,
        *,
        slow_span_ms: float = 500.0,
        baseline_multiplier: float = 3.0,
    ) -> None:
        self.slow_span_ms = slow_span_ms
        self.baseline_multiplier = baseline_multiplier
        self.analyzer = SpanAnalyzer()
        self.latency_tracker = ServiceLatencyTracker()

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Analyze a CanonicalTraceSpan envelope without assuming missing traces are healthy."""
        if envelope.event_type != "trace":
            return None

        insp = self.analyzer.inspect(envelope)
        service = insp.service_name or envelope.source
        mean_ms, p95_ms = self.latency_tracker.observe(service, insp.duration_ms)

        baseline_thresh = (
            max(self.slow_span_ms, mean_ms * self.baseline_multiplier) if mean_ms is not None else self.slow_span_ms
        )
        is_slow = insp.duration_ms > baseline_thresh

        if not insp.is_failed and not is_slow:
            return None

        anomaly_type = "trace_failed_span" if insp.is_failed else "trace_slow_span"
        ratio = max(1.0, insp.duration_ms / max(baseline_thresh, 1e-6))
        severity, sev_score = compute_severity(
            magnitude_ratio=ratio,
            error_rate=0.25 if insp.is_failed else 0.0,
            floor_severity="HIGH" if insp.is_failed else "MEDIUM",
        )
        completeness = 0.85 if insp.is_incomplete_trace_link else 1.0
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=completeness,
            independent_signals=2 if (insp.is_failed and is_slow) else 1,
            correlation_strength=0.7 if insp.is_failed else min(1.0, ratio / 3.0),
            missing_or_contradictory_penalty=0.05 if insp.is_incomplete_trace_link else 0.0,
        )
        return DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, envelope.event_id, anomaly_type),
            event_id=envelope.event_id,
            detector_id=self.detector_id,
            detector_type="trace",
            timestamp=envelope.occurred_at,
            service_name=insp.service_name,
            host=None,
            resource_id=None,
            anomaly_type=anomaly_type,
            severity=severity,
            observed_value=round(insp.duration_ms, 3),
            expected_value=round(mean_ms, 3) if mean_ms is not None else self.slow_span_ms,
            threshold=round(baseline_thresh, 3),
            deviation=round(insp.duration_ms - baseline_thresh, 3),
            confidence=conf,
            evidence_ids=[envelope.event_id, insp.trace_id, insp.span_id],
            source_dataset=envelope.source,
            explanation=(
                f"Trace {anomaly_type} on {service} ({insp.operation_name}): "
                f"duration={insp.duration_ms:.2f}ms, failed={insp.is_failed}, "
                f"trace_id={insp.trace_id}."
            ),
            metadata={
                "detector_version": self.version,
                "trace_id": insp.trace_id,
                "span_id": insp.span_id,
                "parent_span_id": insp.parent_span_id,
                "incomplete_parent_link": insp.is_incomplete_trace_link,
                "service_p95_ms": round(p95_ms, 3) if p95_ms is not None else None,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
