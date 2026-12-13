"""Standard classification, anomaly detection, and correlation evaluation metrics."""

import math

from sklearn.metrics import average_precision_score, roc_auc_score

from app.detection.schemas.evaluation import ClassificationReport, CorrelationReport


def compute_classification_report(
    y_true: list[int],
    y_pred: list[int],
    y_scores: list[float] | None = None,
) -> ClassificationReport:
    """Compute confusion matrix, precision, recall, F1, specificity, FPR, FNR, and AUCs."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred lengths must match")
    n = len(y_true)
    tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    accuracy = (tp + tn) / n if n > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    alert_freq = ((tp + fp) / n) * 1000.0 if n > 0 else 0.0

    roc_auc: float | str = "NOT_APPLICABLE"
    pr_auc: float | str = "NOT_APPLICABLE"
    if y_scores is not None and len(set(y_true)) == 2:
        finite_scores = [0.0 if not math.isfinite(s) else s for s in y_scores]
        roc_auc = round(float(roc_auc_score(y_true, finite_scores)), 4)
        pr_auc = round(float(average_precision_score(y_true, finite_scores)), 4)

    return ClassificationReport(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        specificity=round(specificity, 4),
        accuracy=round(accuracy, 4),
        fpr=round(fpr, 4),
        fnr=round(fnr, 4),
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        alert_frequency_per_1k=round(alert_freq, 2),
    )


def compute_correlation_report(
    *,
    expected_incidents: int,
    created_candidates: int,
    matched_incidents: int,
    duplicate_candidates: int,
    over_correlated_events: int,
    under_correlated_events: int,
) -> CorrelationReport:
    """Compute incident-level correlation accuracy and grouping error rates."""
    inc_recall = matched_incidents / expected_incidents if expected_incidents > 0 else 0.0
    cand_prec = matched_incidents / created_candidates if created_candidates > 0 else 0.0
    grouping_acc = (2 * cand_prec * inc_recall / (cand_prec + inc_recall)) if (cand_prec + inc_recall) > 0 else 0.0
    dup_rate = duplicate_candidates / created_candidates if created_candidates > 0 else 0.0
    over_rate = over_correlated_events / max(1, expected_incidents)
    under_rate = under_correlated_events / max(1, expected_incidents)
    return CorrelationReport(
        expected_incidents=expected_incidents,
        created_candidates=created_candidates,
        matched_incidents=matched_incidents,
        incident_recall=round(inc_recall, 4),
        candidate_precision=round(cand_prec, 4),
        incident_grouping_accuracy=round(grouping_acc, 4),
        duplicate_candidate_rate=round(dup_rate, 4),
        over_correlation_rate=round(over_rate, 4),
        under_correlation_rate=round(under_rate, 4),
    )
