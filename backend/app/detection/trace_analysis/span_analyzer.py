"""Span-level inspection for slow spans, failed spans, and incomplete trace parent links."""

from dataclasses import dataclass

from app.telemetry.schemas.envelope import TelemetryEnvelope


def duration_to_ms(duration: float, unit: str) -> float:
    """Convert canonical trace span duration to milliseconds."""
    if unit == "us":
        return duration / 1000.0
    if unit == "s":
        return duration * 1000.0
    return duration


def is_failed_span_status(status: str | None) -> bool:
    """Identify failed span statuses across OTel, RCAEval, AIOpsArena, and AIOps2020."""
    if status is None:
        return False
    norm = status.strip().lower()
    if norm in {"false", "error", "err", "failed", "fail", "2", "status_code_error"}:
        return True
    try:
        code = int(float(norm))
        return code >= 500 or code == 2
    except ValueError:
        return False


@dataclass(slots=True)
class SpanInspection:
    """Structured inspection outcome for a single CanonicalTraceSpan."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    service_name: str | None
    operation_name: str | None
    duration_ms: float
    is_failed: bool
    is_incomplete_trace_link: bool


class SpanAnalyzer:
    """Tracks recently observed spans per trace_id to inspect parent-child completeness."""

    def __init__(self, *, max_traces: int = 2000) -> None:
        self.max_traces = max_traces
        self._trace_spans: dict[str, set[str]] = {}

    def inspect(self, envelope: TelemetryEnvelope) -> SpanInspection:
        """Extract normalized duration, failure state, and parent-link completeness."""
        p = envelope.payload
        trace_id = str(p.get("trace_id") or "")
        span_id = str(p.get("span_id") or "")
        parent_id = p.get("parent_span_id")
        if trace_id not in self._trace_spans:
            if len(self._trace_spans) >= self.max_traces:
                oldest = next(iter(self._trace_spans))
                del self._trace_spans[oldest]
            self._trace_spans[trace_id] = set()
        seen_spans = self._trace_spans[trace_id]
        seen_spans.add(span_id)

        dur_raw = float(p.get("duration") or 0.0)
        unit = str(p.get("duration_unit") or "ms")
        dur_ms = duration_to_ms(dur_raw, unit)
        failed = is_failed_span_status(str(p.get("status")) if p.get("status") is not None else None)
        incomplete = bool(parent_id) and str(parent_id) not in seen_spans

        return SpanInspection(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=str(parent_id) if parent_id else None,
            service_name=str(p.get("service_name")) if p.get("service_name") else None,
            operation_name=str(p.get("operation_name")) if p.get("operation_name") else None,
            duration_ms=dur_ms,
            is_failed=failed,
            is_incomplete_trace_link=incomplete,
        )
