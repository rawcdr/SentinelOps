"""Train/validation-only threshold calibration preventing test-set leakage."""

from app.detection.evaluation.detection_evaluator import compute_classification_report


def select_best_zscore_threshold(
    val_scores: list[float],
    val_labels: list[int],
    candidates: tuple[float, ...] = (2.0, 2.5, 3.0, 3.5, 4.0),
) -> tuple[float, float]:
    """Select the Z-score threshold maximizing F1 strictly on validation data."""
    best_t = candidates[0]
    best_f1 = -1.0
    for thresh in candidates:
        preds = [1 if abs(s) >= thresh else 0 for s in val_scores]
        rep = compute_classification_report(val_labels, preds)
        if rep.f1 > best_f1:
            best_f1 = rep.f1
            best_t = thresh
    return best_t, best_f1
