"""Dataset metadata schema for the SentinelOps dataset registry."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Modality = Literal["logs", "metrics", "traces", "incidents", "schemas", "live_telemetry"]
ModalityStatus = Literal["AVAILABLE", "NOT_AVAILABLE", "PARTIAL"]
IngestionStatus = Literal["NOT_INGESTED", "SAMPLED", "INGESTED", "METADATA_ONLY", "UNAVAILABLE"]
ValidationStatus = Literal["NOT_VALIDATED", "VALID", "VALID_WITH_WARNINGS", "INVALID", "UNAVAILABLE"]


class DatasetMetadata(BaseModel):
    """Structured inventory and status metadata for a registered dataset."""

    dataset_id: str = Field(description="Stable lowercase registry key (e.g., rcaeval_re2).")
    dataset_name: str = Field(description="Human-readable dataset name.")
    dataset_version: str | None = Field(default=None, description="Version or git/HF revision if known.")
    source_path: str = Field(description="Workspace-relative path under peripherals/.")
    license: str = Field(description="Dataset license or usage restriction summary.")
    attribution: str = Field(description="Upstream authors, repository, or paper citation.")
    modalities: list[Modality] = Field(description="Supported modalities present in this dataset.")
    modality_availability: dict[str, ModalityStatus] = Field(
        default_factory=dict,
        description="Explicit per-modality status (AVAILABLE, NOT_AVAILABLE, PARTIAL).",
    )
    file_count: int = Field(ge=0, description="Non-hidden source files counted in dataset root.")
    record_count: int | None = Field(default=None, description="Known or sampled record count when inspected.")
    size_bytes: int = Field(ge=0, description="Total size in bytes across source files.")
    ingestion_status: IngestionStatus = Field(default="NOT_INGESTED")
    validation_status: ValidationStatus = Field(default="NOT_VALIDATED")
    schema_version: str = Field(default="1.0.0", description="Canonical schema contract version.")
    last_inspected_at: datetime = Field(description="UTC timestamp of latest dataset inspection.")
    notes: list[str] = Field(default_factory=list, description="Known caveats and adapter notes.")
