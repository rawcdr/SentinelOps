"""API response schemas for dataset registry endpoints."""

from typing import Any

from pydantic import BaseModel, Field

from app.data.schemas.dataset_metadata import DatasetMetadata


class DatasetListResponse(BaseModel):
    """Response for GET /api/v1/datasets."""

    count: int = Field(ge=0)
    datasets: list[DatasetMetadata]


class DatasetPreviewResponse(BaseModel):
    """Controlled paginated sample preview response."""

    dataset_id: str
    modality: str
    case_id: str | None = None
    limit: int
    offset: int
    count: int
    records: list[dict[str, Any]]
