"""Typed evaluation metrics schemas for Phase 03 offline and synthetic benchmarks."""

from typing import Any

from pydantic import BaseModel, Field


class ClassificationReport(BaseModel):
    """Binary event-level or window-level classification metrics."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    specificity: float = 0.0
    accuracy: float = 0.0
    fpr: float = 0.0
    fnr: float = 0.0
    roc_auc: float | str = "NOT_APPLICABLE"
    pr_auc: float | str = "NOT_APPLICABLE"
    alert_frequency_per_1k: float = 0.0


class CorrelationReport(BaseModel):
    """Incident-level correlation quality metrics."""

    expected_incidents: int = 0
    created_candidates: int = 0
    matched_incidents: int = 0
    incident_recall: float = 0.0
    candidate_precision: float = 0.0
    incident_grouping_accuracy: float = 0.0
    duplicate_candidate_rate: float = 0.0
    over_correlation_rate: float = 0.0
    under_correlation_rate: float = 0.0


class DetectionBenchmarkReport(BaseModel):
    """Combined benchmark evaluation summary for a dataset or scenario suite."""

    experiment_id: str
    experiment_type: str
    dataset: str
    split: str
    detector: str
    sample_count: int
    duration_seconds: float
    events_per_second: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    detection_delay_seconds: float | str = "NOT_APPLICABLE"
    classification: ClassificationReport
    correlation: CorrelationReport | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
