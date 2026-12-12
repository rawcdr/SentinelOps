"""External protocol DTOs for FastAPI ingestion gateway and historical replay."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.data.schemas.incident import IncidentSeverity


class LogIngestItem(BaseModel):
    """Incoming live or forwarded log record (external DTO)."""

    timestamp: str | int | float | datetime
    source_service: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=128)
    severity: str | None = Field(default=None, max_length=32)
    component: str | None = Field(default=None, max_length=128)
    message: str = Field(min_length=1, max_length=65_536)
    trace_id: str | None = Field(default=None, max_length=64)
    span_id: str | None = Field(default=None, max_length=32)
    source_record_id: str | None = Field(default=None, max_length=128)
    attributes: dict[str, Any] = Field(default_factory=dict)


class LogIngestBatchRequest(BaseModel):
    """Batch request for POST /api/v1/ingest/logs."""

    source: str = Field(min_length=1, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    events: list[LogIngestItem] = Field(min_length=1, max_length=1000)


class MetricIngestItem(BaseModel):
    """Incoming metric point (external DTO)."""

    timestamp: str | int | float | datetime
    metric_name: str = Field(min_length=1, max_length=256)
    metric_value: float
    metric_type: Literal["gauge", "counter", "histogram", "summary", "unknown"] = "gauge"
    unit: str | None = Field(default=None, max_length=64)
    service_name: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=128)
    resource_id: str | None = Field(default=None, max_length=256)
    source_record_id: str | None = Field(default=None, max_length=128)
    attributes: dict[str, Any] = Field(default_factory=dict)


class MetricIngestBatchRequest(BaseModel):
    """Batch request for POST /api/v1/ingest/metrics."""

    source: str = Field(min_length=1, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    events: list[MetricIngestItem] = Field(min_length=1, max_length=1000)


class TraceIngestItem(BaseModel):
    """Incoming distributed trace span (external DTO)."""

    trace_id: str = Field(min_length=1, max_length=64)
    span_id: str = Field(min_length=1, max_length=32)
    parent_span_id: str | None = Field(default=None, max_length=32)
    timestamp: str | int | float | datetime
    duration: float = Field(ge=0.0)
    duration_unit: Literal["us", "ms", "s", "unknown"] = "ms"
    service_name: str | None = Field(default=None, max_length=128)
    operation_name: str | None = Field(default=None, max_length=256)
    status: str | None = Field(default=None, max_length=64)
    source_record_id: str | None = Field(default=None, max_length=128)
    attributes: dict[str, Any] = Field(default_factory=dict)


class TraceIngestBatchRequest(BaseModel):
    """Batch request for POST /api/v1/ingest/traces."""

    source: str = Field(min_length=1, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    events: list[TraceIngestItem] = Field(min_length=1, max_length=1000)


class IngestedErrorRecord(BaseModel):
    """Quarantined ingestion error record routed to telemetry.ingestion.errors."""

    error_id: str
    occurred_at: datetime
    source: str
    event_type: str
    reason: str
    raw_snippet: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = None
    replay_run_id: str | None = None


class IngestionAckResponse(BaseModel):
    """Response returned by ingestion endpoints."""

    request_id: str
    correlation_id: str
    status: Literal["accepted", "partial", "rejected"]
    received_count: int = Field(ge=0)
    accepted_count: int = Field(ge=0)
    duplicate_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    published_count: int = Field(ge=0)
    quarantined_count: int = Field(ge=0)
    transport_mode: Literal["nats_jetstream", "in_memory_fallback"]
    errors: list[str] = Field(default_factory=list)


class IngestionHealthResponse(BaseModel):
    """Health response for GET /api/v1/ingestion/health."""

    status: Literal["ok", "degraded"]
    transport_mode: Literal["nats_jetstream", "in_memory_fallback"]
    nats_connected: bool
    circuit_breaker_state: str
    ollama_dependency: Literal["NOT_REQUIRED"] = "NOT_REQUIRED"
    checked_at: datetime


class IngestionStatsResponse(BaseModel):
    """Statistics response for GET /api/v1/ingestion/statistics."""

    total_received: int = 0
    logs_received: int = 0
    metrics_received: int = 0
    traces_received: int = 0
    valid_events: int = 0
    invalid_events: int = 0
    rejected_events: int = 0
    duplicate_events: int = 0
    published_events: int = 0
    consumed_events: int = 0
    quarantined_events: int = 0
    consumer_retries: int = 0
    dlq_events: int = 0
    active_replays: int = 0
    transport_mode: Literal["nats_jetstream", "in_memory_fallback"] = "in_memory_fallback"


class ReplayStartRequest(BaseModel):
    """Request body to explicitly start a bounded historical dataset replay."""

    dataset_id: str = Field(min_length=1, max_length=64)
    modality: Literal["logs", "metrics", "traces", "incidents"]
    case_id: str | None = Field(default=None, max_length=128)
    limit: int = Field(default=100, ge=1, le=50_000)
    batch_size: int = Field(default=50, ge=1, le=1000)
    rate_limit_rps: float = Field(default=200.0, gt=0.0, le=5000.0)
    playback_mode: Literal["accelerated", "preserve_timestamps"] = "accelerated"
    severity_hint: IncidentSeverity | None = None

    @field_validator("dataset_id")
    @classmethod
    def _clean_dataset_id(cls, value: str) -> str:
        return value.strip()


class ReplayStatusResponse(BaseModel):
    """Progress and audit summary for a replay run."""

    replay_run_id: str
    dataset_id: str
    modality: str
    case_id: str | None = None
    status: Literal["running", "paused", "stopped", "completed", "failed"]
    started_at: datetime
    finished_at: datetime | None = None
    limit: int
    batch_size: int
    rate_limit_rps: float
    playback_mode: str
    records_read: int = 0
    records_published: int = 0
    records_duplicated: int = 0
    records_failed: int = 0
    records_skipped: int = 0
    error: str | None = None
