"""Canonical distributed trace span schema."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

DurationUnit = Literal["us", "ms", "s", "unknown"]


class CanonicalTraceSpan(BaseModel):
    """Normalized distributed trace span preserving parent-child relationships."""

    trace_id: str = Field(description="Original distributed trace identifier.")
    span_id: str = Field(description="Original span identifier.")
    parent_span_id: str | None = Field(default=None, description="Parent span identifier if span is non-root.")
    timestamp: datetime = Field(description="UTC-normalized span start timestamp.")
    raw_timestamp: str | None = Field(default=None, description="Original start timestamp string.")
    duration: float = Field(ge=0.0, description="Span duration in units given by duration_unit.")
    duration_unit: DurationUnit = Field(default="unknown", description="Original unit of the duration field.")
    service_name: str | None = Field(default=None, description="Service executing the span.")
    operation_name: str | None = Field(default=None, description="RPC, HTTP, or local method name.")
    status: str | None = Field(default=None, description="Preserved span status code or success indicator.")
    attributes: dict[str, Any] = Field(
        default_factory=dict,
        description="Source-specific span attributes (callType, dsName, etc.).",
    )
    source_dataset: str = Field(description="Registered dataset identifier.")
    source_file: str = Field(default="", description="Relative source file or archive member path.")
    source_record_id: str = Field(default="", description="Source row index or identifier.")


CanonicalTrace = CanonicalTraceSpan
