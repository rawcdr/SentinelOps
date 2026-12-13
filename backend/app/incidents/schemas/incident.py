"""Incident lifecycle, timeline, candidate ingestion, and API schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.detection.schemas.signal import SeverityLevel

IncidentStatus = Literal[
    "OPEN",
    "ACKNOWLEDGED",
    "INVESTIGATING",
    "MITIGATING",
    "RESOLVED",
    "CLOSED",
    "REOPENED",
]

TimelineEventType = Literal[
    "INCIDENT_CREATED",
    "CANDIDATE_ATTACHED",
    "EVIDENCE_ATTACHED",
    "SEVERITY_CHANGED",
    "STATUS_CHANGED",
    "SERVICE_ASSOCIATION_CHANGED",
    "INCIDENT_ACKNOWLEDGED",
    "INCIDENT_INVESTIGATING",
    "INCIDENT_MITIGATING",
    "INCIDENT_RESOLVED",
    "INCIDENT_CLOSED",
    "INCIDENT_REOPENED",
    "RECOVERY_VERIFICATION_RECORDED",
]


class IncidentEventSchema(BaseModel):
    """Append-only incident timeline entry."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    event_type: str
    previous_value: str | None = None
    new_value: str | None = None
    actor: str
    reason: str
    timestamp: datetime
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class IncidentSummary(BaseModel):
    """Compact incident representation returned by list endpoints."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_number: str
    fingerprint: str
    title: str
    description: str
    status: IncidentStatus
    severity: SeverityLevel
    confidence: float
    primary_service: str
    affected_services: list[str]
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    source_candidate_id: str
    occurrence_count: int
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class IncidentDetail(IncidentSummary):
    """Detailed incident view including candidate links, evidence count, and recent timeline."""

    candidate_ids: list[str] = Field(default_factory=list)
    evidence_count: int = 0
    timeline_count: int = 0


class TransitionRequest(BaseModel):
    """Validated human or policy-authorized lifecycle transition request."""

    actor: str = Field(min_length=2, max_length=128, description="Authenticated actor or service identity.")
    reason: str = Field(min_length=3, max_length=1024, description="Explicit transition justification.")
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _reject_untrusted_llm_actor(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("actor must not be blank")
        lowered = cleaned.lower()
        if lowered.startswith("llm") or "untrusted" in lowered or "telemetry_payload" in lowered:
            raise ValueError("Untrusted LLM or telemetry identifiers cannot authorize lifecycle transitions directly")
        return cleaned


class SeverityChangeRequest(BaseModel):
    """Validated severity adjustment with explicit reason."""

    severity: SeverityLevel
    actor: str = Field(min_length=2, max_length=128)
    reason: str = Field(min_length=3, max_length=1024)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _reject_untrusted_llm_actor(cls, value: str) -> str:
        return TransitionRequest._reject_untrusted_llm_actor(value)


class CandidateIngestResponse(BaseModel):
    """Result of deterministic candidate-to-incident processing."""

    candidate_id: str
    action: Literal["created", "merged", "reopened", "duplicate_suppressed"]
    incident_id: str
    incident_number: str
    status: IncidentStatus
    severity: SeverityLevel
    evidence_added: int
    latency_ms: float


class PaginatedIncidentsResponse(BaseModel):
    """Paginated incident listing supporting offset and cursor."""

    total: int
    count: int
    next_offset: int | None = None
    incidents: list[IncidentSummary]


class PaginatedTimelineResponse(BaseModel):
    """Paginated append-only timeline response."""

    incident_id: str
    total: int
    count: int
    events: list[IncidentEventSchema]


class IncidentStatistics(BaseModel):
    """Operational statistics for incident management & candidate consumer."""

    total_incidents: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    candidates_processed: int
    incidents_created: int
    candidates_merged: int
    duplicates_suppressed: int
    evidence_items_stored: int
    invalid_transitions_rejected: int
    transport_mode: str
