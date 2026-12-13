"""Canonical Phase 04 evidence schemas with strict provenance separation."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EvidenceType = Literal[
    "detection_signal",
    "metric_anomaly",
    "log_anomaly",
    "trace_latency_anomaly",
    "service_health_change",
    "related_incident_event",
    "service_dependency_context",
]


class EvidenceSchema(BaseModel):
    """Persistent evidence record preserving raw observations separately from descriptions."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    evidence_type: EvidenceType | str
    source_event_id: str | None = None
    source_signal_id: str | None = None
    dedup_key: str
    service_name: str | None = None
    timestamp: datetime
    summary: str
    structured_payload: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class PaginatedEvidenceResponse(BaseModel):
    """Filtered, chronological paginated evidence response."""

    incident_id: str
    total: int
    count: int
    evidence: list[EvidenceSchema]
