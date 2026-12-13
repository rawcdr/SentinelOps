"""Canonical DetectionSignal schema emitted by all Phase 03 detectors."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

DetectorType = Literal["rule", "statistical", "ml", "log", "trace"]
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class DetectionSignal(BaseModel):
    """Evidence-backed anomaly signal produced deterministically without LLM involvement."""

    signal_id: str = Field(description="Deterministic signal identifier.")
    event_id: str = Field(description="Originating TelemetryEnvelope event_id.")
    detector_id: str = Field(description="Unique detector or rule identifier.")
    detector_type: DetectorType = Field(description="Detector family.")
    timestamp: datetime = Field(description="UTC timestamp of the anomalous observation.")
    service_name: str | None = Field(default=None, description="Affected service if known.")
    host: str | None = Field(default=None, description="Affected host or node if known.")
    resource_id: str | None = Field(default=None, description="Pod, container, DB, or CMDB resource.")
    anomaly_type: str = Field(description="Normalized anomaly category (e.g., cpu_high, slow_span).")
    severity: SeverityLevel = Field(description="Deterministic severity classification.")
    observed_value: float | None = Field(default=None, description="Actual measured value observed in telemetry.")
    expected_value: float | None = Field(default=None, description="Calculated baseline or expected value.")
    threshold: float | None = Field(default=None, description="Configured threshold or statistical cutoff.")
    deviation: float | None = Field(
        default=None, description="Calculated deviation (e.g. z-score, excess ratio, delta)."
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Detector confidence score in [0, 1]; separated from severity.",
    )
    evidence_ids: list[str] = Field(
        min_length=1,
        description="Non-empty list of originating event/span/log record IDs.",
    )
    source_dataset: str | None = Field(default=None, description="Source dataset or live service identifier.")
    source_type: str = Field(default="live_http", description="Ingestion source classification.")
    explanation: str = Field(description="Deterministic human-readable explanation of the trigger.")
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Detector version, rule configuration, confidence_method, and extra context.",
    )
