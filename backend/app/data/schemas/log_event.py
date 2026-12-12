"""Canonical log event schema preserving raw messages, source lineage, and labels."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "UNKNOWN"]
AnomalyLabel = Literal["NORMAL", "ANOMALY", "UNKNOWN"]


class CanonicalLogEvent(BaseModel):
    """Normalized log record emitted by dataset adapters and future live collectors."""

    event_id: str = Field(description="Deterministic unique ID derived from dataset, file, and record.")
    timestamp: datetime = Field(description="UTC-normalized event timestamp.")
    raw_timestamp: str | None = Field(default=None, description="Original unparsed timestamp string from source.")
    source_timezone: str | None = Field(
        default=None, description="Source timezone if explicitly known, otherwise 'UNSPECIFIED'."
    )
    source_dataset: str = Field(description="Registered dataset identifier (e.g., loghub_hdfs).")
    source_file: str = Field(description="Relative source file or archive member path.")
    source_record_id: str = Field(description="Line number, row index, or upstream log_id.")
    service_name: str | None = Field(default=None, description="Microservice or application name if present in source.")
    host: str | None = Field(default=None, description="Host, node, or container instance ID.")
    severity: SeverityLevel = Field(default="UNKNOWN", description="Normalized severity level.")
    component: str | None = Field(default=None, description="Subsystem or logger component.")
    message: str = Field(description="Exact original log message preserved unmodified.")
    normalized_message: str = Field(description="Whitespace-normalized / redacted template-ready log message.")
    template_id: str | None = Field(default=None, description="Matched log template ID if available.")
    anomaly_label: AnomalyLabel | None = Field(
        default=None, description="Ground-truth anomaly label; never populated by predictions."
    )
    raw_label: str | None = Field(default=None, description="Original source label or alert tag.")
    trace_id: str | None = Field(default=None, description="Associated distributed trace ID if present.")
    span_id: str | None = Field(default=None, description="Associated span ID if present.")
    attributes: dict[str, Any] = Field(
        default_factory=dict, description="Source-specific preserved metadata attributes."
    )
