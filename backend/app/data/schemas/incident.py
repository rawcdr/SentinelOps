"""Canonical incident / fault ground-truth record schema."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IncidentSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]


class CanonicalIncidentRecord(BaseModel):
    """Ground-truth fault injection or failure scenario record."""

    incident_id: str = Field(description="Deterministic unique incident record identifier.")
    source_dataset: str = Field(description="Registered dataset identifier.")
    scenario_id: str = Field(description="Dataset case or fault scenario identifier.")
    start_time: datetime | None = Field(default=None, description="UTC scenario start time if known.")
    end_time: datetime | None = Field(default=None, description="UTC scenario end time if known.")
    affected_services: list[str] = Field(
        default_factory=list, description="Services or entities impacted by the fault."
    )
    fault_type: str | None = Field(default=None, description="Fault category (e.g., cpu, delay, loss).")
    fault_injection_time: datetime | None = Field(default=None, description="UTC fault injection onset timestamp.")
    raw_fault_injection_time: str | None = Field(
        default=None, description="Original unparsed fault injection timestamp."
    )
    ground_truth_root_cause: str | None = Field(
        default=None,
        description="Explicit ground-truth root cause entity/service; never inferred.",
    )
    severity: IncidentSeverity = Field(default="UNKNOWN", description="Severity if provided by source.")
    associated_log_ids: list[str] = Field(default_factory=list)
    associated_metric_ids: list[str] = Field(default_factory=list)
    associated_trace_ids: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional ground-truth fields from source.")
