"""Canonical CorrelatedIncidentCandidate schema produced by the correlation engine."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.detection.schemas.signal import DetectionSignal, SeverityLevel

CandidateStatus = Literal["OPEN", "UPDATED", "SUPPRESSED", "EXPIRED"]


class CorrelatedIncidentCandidate(BaseModel):
    """Detection-stage correlated incident candidate forwarded toward Phase 04."""

    candidate_id: str = Field(description="Deterministic candidate identifier for dedup/update.")
    first_seen: datetime = Field(description="UTC timestamp of earliest grouped signal.")
    last_seen: datetime = Field(description="UTC timestamp of most recent grouped signal.")
    affected_services: list[str] = Field(default_factory=list, description="Services implicated by grouped signals.")
    affected_resources: list[str] = Field(
        default_factory=list, description="Hosts, containers, or DB instances implicated."
    )
    detection_signals: list[DetectionSignal] = Field(
        min_length=1, description="Supporting detection signals grouped into this candidate."
    )
    related_event_ids: list[str] = Field(
        default_factory=list, description="Deduplicated event IDs across supporting signals."
    )
    correlation_reasons: list[str] = Field(
        min_length=1,
        description="Explicit rules, identifiers, time windows, and service edges explaining grouping.",
    )
    probable_symptoms: list[str] = Field(
        default_factory=list, description="Observed anomaly_type symptoms without claiming root cause."
    )
    severity: SeverityLevel = Field(description="Aggregated candidate severity.")
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Heuristic or calibrated confidence score in [0, 1].",
    )
    status: CandidateStatus = Field(default="OPEN", description="Candidate lifecycle state.")
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Correlation window, dedup key, uncertain_evidence, and confidence_method.",
    )
