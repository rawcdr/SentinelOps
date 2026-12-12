"""Metric normalization helpers."""

import math


def parse_finite_float(value: object) -> float | None:
    """Parse a numeric value and reject NaN/Infinity."""
    if value is None:
        return None
    try:
        parsed = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) else None
