"""Service layer for safe dataset inspection, validation, statistics, and previews."""

from pathlib import Path
from typing import Any

from app.data.registry.dataset_registry import DatasetRegistry
from app.data.schemas.dataset_metadata import DatasetMetadata
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.integrity_checks import validate_safe_identifier


class DatasetService:
    """Safe facade exposing dataset registry operations to the API and CLI."""

    def __init__(self, peripherals_root: Path) -> None:
        self.registry = DatasetRegistry(peripherals_root=peripherals_root)

    def list_datasets(self) -> list[DatasetMetadata]:
        """List metadata for all registered datasets."""
        return self.registry.list_metadata()

    def get_dataset(self, dataset_id: str) -> DatasetMetadata:
        """Get metadata for a registered dataset."""
        safe_id = validate_safe_identifier(dataset_id)
        return self.registry.get_metadata(safe_id)

    def get_statistics(self, dataset_id: str) -> DatasetStatistics:
        """Return modality availability and structural statistics."""
        safe_id = validate_safe_identifier(dataset_id)
        return self.registry.get_adapter(safe_id).get_statistics()

    def validate_dataset(
        self,
        dataset_id: str,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        """Run bounded sample validation for ``dataset_id``."""
        safe_id = validate_safe_identifier(dataset_id)
        return self.registry.get_adapter(safe_id).validate(
            sample_limit=sample_limit,
            case_id=case_id,
        )

    def preview_records(
        self,
        dataset_id: str,
        *,
        modality: str,
        limit: int = 10,
        offset: int = 0,
        case_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return bounded normalized sample records for ``dataset_id`` and ``modality``."""
        safe_id = validate_safe_identifier(dataset_id)
        adapter = self.registry.get_adapter(safe_id)
        records = adapter.normalize(modality, limit=limit, offset=offset, case_id=case_id)
        return [rec.model_dump(mode="json") for rec in records]
