"""Distributed trace span normalization helpers."""

from app.data.normalization.metric_normalizer import parse_finite_float


def normalize_duration(raw_duration: object) -> float | None:
    """Parse non-negative span duration preserving source scale."""
    val = parse_finite_float(raw_duration)
    if val is None or val < 0.0:
        return None
    return val


def normalize_parent_span(raw_parent: object) -> str | None:
    """Treat sentinel empty/None parent span values as None."""
    if raw_parent is None:
        return None
    text = str(raw_parent).strip()
    if not text or text.lower() in {"none", "null", "nan", "-"}:
        return None
    return text
