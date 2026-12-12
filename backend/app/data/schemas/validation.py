"""Validation report, dataset statistics, and benchmark manifest schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.data.schemas.dataset_metadata import ModalityStatus


class ValidationReport(BaseModel):
    """Structured quality and integrity report emitted by dataset validation."""

    dataset_id: str
    run_mode: Literal["SAMPLE_RUN", "FULL_DATASET_RUN", "VALIDATION_ONLY"]
    validated_at: datetime
    total_inspected: int = Field(ge=0)
    valid_records: int = Field(ge=0)
    invalid_records: int = Field(ge=0)
    skipped_records: int = Field(ge=0)
    duplicate_records: int = Field(ge=0)
    timestamp_anomalies: int = Field(ge=0)
    normalization_failures: int = Field(ge=0)
    missing_field_counts: dict[str, int] = Field(default_factory=dict)
    unsupported_fields: list[str] = Field(default_factory=list)
    modality_statuses: dict[str, ModalityStatus] = Field(default_factory=dict)
    sample_errors: list[str] = Field(default_factory=list)
    valid_percentage: float = Field(ge=0.0, le=100.0)


class DatasetStatistics(BaseModel):
    """Summary statistics and modality availability for a registered dataset."""

    dataset_id: str
    inspected_at: datetime
    file_count: int = Field(ge=0)
    size_bytes: int = Field(ge=0)
    modality_statuses: dict[str, ModalityStatus] = Field(default_factory=dict)
    case_count: int | None = Field(default=None)
    sampled_record_counts: dict[str, int] = Field(default_factory=dict)
    details: dict[str, Any] = Field(default_factory=dict)


class BenchmarkSplitRecord(BaseModel):
    """Single unit (case, block, scenario, or time window) assigned to a benchmark split."""

    unit_id: str = Field(description="Case, scenario, host, or block identifier preventing leakage.")
    split: Literal["train", "val", "test"]
    label: str | None = Field(default=None)
    fault_type: str | None = Field(default=None)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BenchmarkManifest(BaseModel):
    """Reproducible benchmark split manifest ensuring zero incident/case leakage."""

    benchmark_id: str
    task_type: Literal[
        "log_anomaly_detection",
        "metric_anomaly_detection",
        "trace_analysis",
        "fault_classification",
        "multimodal_rca",
    ]
    source_dataset: str
    dataset_version: str | None = None
    split_methodology: str
    leakage_prevention_rule: str
    random_seed: int | None = None
    created_at: datetime
    total_units: int = Field(ge=0)
    split_counts: dict[str, int] = Field(default_factory=dict)
    splits: list[BenchmarkSplitRecord] = Field(default_factory=list)
