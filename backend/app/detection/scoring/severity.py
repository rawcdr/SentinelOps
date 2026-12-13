"""Deterministic severity scoring separated from detector confidence."""

from app.detection.schemas.signal import SeverityLevel

_SEVERITY_ORDER: dict[SeverityLevel, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def max_severity(levels: list[SeverityLevel]) -> SeverityLevel:
    """Return the highest severity level across ``levels``."""
    if not levels:
        return "LOW"
    return max(levels, key=lambda lvl: _SEVERITY_ORDER[lvl])


def compute_severity(
    *,
    magnitude_ratio: float,
    duration_seconds: float = 0.0,
    affected_services_count: int = 1,
    error_rate: float = 0.0,
    criticality_weight: float = 1.0,
    correlated_signals_count: int = 1,
    floor_severity: SeverityLevel | None = None,
) -> tuple[SeverityLevel, float]:
    """Compute severity (LOW/MEDIUM/HIGH/CRITICAL) from measurable operational factors.

    Weighted score components:
      - magnitude_component (0..40): excess relative to threshold/baseline
      - duration_component  (0..15): sustained anomaly duration up to 300s
      - blast_component     (0..20): number of affected services * criticality
      - error_component     (0..15): observed error rate / failure fraction
      - signal_component    (0..10): independent corroborating signals
    """
    mag = min(40.0, max(0.0, (magnitude_ratio - 1.0) * 40.0 + 10.0))
    dur = min(15.0, max(0.0, (duration_seconds / 300.0) * 15.0))
    blast = min(20.0, max(1, affected_services_count) * 6.0 * max(0.5, criticality_weight))
    err = min(15.0, max(0.0, error_rate) * 30.0)
    sigs = min(10.0, max(0, correlated_signals_count - 1) * 3.5)

    score = round(mag + dur + blast + err + sigs, 2)
    if score >= 75.0:
        level: SeverityLevel = "CRITICAL"
    elif score >= 50.0:
        level = "HIGH"
    elif score >= 28.0:
        level = "MEDIUM"
    else:
        level = "LOW"

    if floor_severity is not None and _SEVERITY_ORDER[floor_severity] > _SEVERITY_ORDER[level]:
        level = floor_severity
    return level, score
