"""REST API routes for dataset discovery, statistics, validation, and safe previews."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.config.settings import Settings, get_settings
from app.data.adapters.base import UnsupportedModalityError
from app.data.registry.adapter_registry import UnknownDatasetError
from app.data.schemas.dataset_metadata import DatasetMetadata
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.services.dataset_service import DatasetService
from app.schemas.datasets import DatasetListResponse, DatasetPreviewResponse

router = APIRouter(prefix="/api/v1/datasets", tags=["datasets"])


def get_dataset_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> DatasetService:
    """Construct DatasetService bound to configured peripherals directory."""
    return DatasetService(peripherals_root=settings.resolved_peripherals_dir)


@router.get("", response_model=DatasetListResponse, summary="List registered datasets")
async def list_datasets(
    service: Annotated[DatasetService, Depends(get_dataset_service)],
) -> DatasetListResponse:
    """Return metadata for all registered datasets."""
    items = service.list_datasets()
    return DatasetListResponse(count=len(items), datasets=items)


@router.get("/{dataset_id}", response_model=DatasetMetadata, summary="Get dataset metadata")
async def get_dataset(
    dataset_id: str,
    service: Annotated[DatasetService, Depends(get_dataset_service)],
) -> DatasetMetadata:
    """Return metadata for a single registered dataset."""
    try:
        return service.get_dataset(dataset_id)
    except UnknownDatasetError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/{dataset_id}/statistics",
    response_model=DatasetStatistics,
    summary="Get dataset statistics",
)
async def get_dataset_statistics(
    dataset_id: str,
    service: Annotated[DatasetService, Depends(get_dataset_service)],
) -> DatasetStatistics:
    """Return file counts, sizes, and modality availability for ``dataset_id``."""
    try:
        return service.get_statistics(dataset_id)
    except UnknownDatasetError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/{dataset_id}/validation",
    response_model=ValidationReport,
    summary="Validate dataset sample",
)
async def validate_dataset(
    dataset_id: str,
    service: Annotated[DatasetService, Depends(get_dataset_service)],
    sample_limit: int = Query(default=100, ge=1, le=500),
    case_id: str | None = Query(default=None),
) -> ValidationReport:
    """Run bounded sample validation and return data quality metrics."""
    try:
        return service.validate_dataset(dataset_id, sample_limit=sample_limit, case_id=case_id)
    except UnknownDatasetError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (UnsupportedModalityError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/{dataset_id}/preview",
    response_model=DatasetPreviewResponse,
    summary="Preview bounded normalized sample records",
)
async def preview_dataset_records(
    dataset_id: str,
    service: Annotated[DatasetService, Depends(get_dataset_service)],
    modality: str = Query(..., description="Target modality (logs, metrics, traces, incidents)."),
    limit: int = Query(default=10, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    case_id: str | None = Query(default=None),
) -> DatasetPreviewResponse:
    """Return a paginated, bounded preview of normalized canonical records."""
    try:
        records: list[dict[str, Any]] = service.preview_records(
            dataset_id,
            modality=modality,
            limit=limit,
            offset=offset,
            case_id=case_id,
        )
    except UnknownDatasetError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (UnsupportedModalityError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return DatasetPreviewResponse(
        dataset_id=dataset_id,
        modality=modality,
        case_id=case_id,
        limit=limit,
        offset=offset,
        count=len(records),
        records=records,
    )
