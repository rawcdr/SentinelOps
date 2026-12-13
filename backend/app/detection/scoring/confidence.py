"""Explainable confidence calculation explicitly distinguishing heuristic vs calibrated."""


def compute_confidence(
    *,
    data_completeness: float = 1.0,
    independent_signals: int = 1,
    correlation_strength: float = 0.5,
    missing_or_contradictory_penalty: float = 0.0,
    calibrated_reliability: float | None = None,
) -> tuple[float, str, dict[str, float]]:
    """Calculate bounded confidence in [0.05, 0.99] with explicit provenance.

    If ``calibrated_reliability`` (e.g., offline validation precision) is provided, it anchors
    the base score and returns ``"calibrated_reliability"``; otherwise marks ``"heuristic"``.
    """
    comp = min(1.0, max(0.0, data_completeness))
    corr = min(1.0, max(0.0, correlation_strength))
    penalty = min(0.5, max(0.0, missing_or_contradictory_penalty))
    multi_bonus = min(0.25, max(0, independent_signals - 1) * 0.08)

    if calibrated_reliability is not None:
        base = min(1.0, max(0.0, calibrated_reliability))
        method = "calibrated_reliability"
        raw = (0.55 * base) + (0.20 * comp) + (0.15 * corr) + multi_bonus - penalty
    else:
        method = "heuristic"
        raw = 0.30 + (0.25 * comp) + (0.25 * corr) + multi_bonus - penalty

    bounded = round(min(0.99, max(0.05, raw)), 4)
    breakdown = {
        "data_completeness": round(comp, 4),
        "independent_signals_bonus": round(multi_bonus, 4),
        "correlation_strength": round(corr, 4),
        "missing_or_contradictory_penalty": round(penalty, 4),
    }
    return bounded, method, breakdown
