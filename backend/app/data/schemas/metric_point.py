"""Canonical metric point schema preserving units, metric types, and lineage."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

MetricType = Literal["gauge", "counter", "histogram", "summary", "unknown"]
MetricGroundTruthLabel = Literal["NORMAL", "ANOMALY", "UNKNOWN"]


class CanonicalMetricPoint(BaseModel):
    """Normalized time-series metric sample."""

    metric_id: str = Field(description="Deterministic unique metric sample identifier.")
    timestamp: datetime = Field(description="UTC-normalized measurement timestamp.")
    raw_timestamp: str | None = Field(default=None, description="Original timestamp value from source.")
    source_dataset: str = Field(description="Registered dataset identifier.")
    source_file: str = Field(default="", description="Relative source file or archive member path.")
    source_record_id: str = Field(default="", description="Row index or source item ID.")
    metric_name: str = Field(description="Original KPI or counter name.")
    metric_value: float = Field(description="Finite numeric metric value.")
    metric_type: MetricType = Field(default="unknown", description="Metric semantic type.")
    unit: str | None = Field(default=None, description="Unit string if known from source metadata.")
    service_name: str | None = Field(default=None, description="Target microservice name if known.")
    host: str | None = Field(default=None, description="Host or node identifier if known.")
    resource_id: str | None = Field(default=None, description="Container, pod, database, or CMDB instance identifier.")
    attributes: dict[str, Any] = Field(
        default_factory=dict, description="Preserved source attributes (e.g., bomc_id, itemid)."
    )
    ground_truth_label: MetricGroundTruthLabel | None = Field(
        default=None, description="Ground-truth anomaly label if known."
    )
