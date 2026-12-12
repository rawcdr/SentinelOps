"""Abstract base interface shared by all SentinelOps dataset adapters."""

from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.incident import CanonicalIncidentRecord
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker


class UnsupportedModalityError(ValueError):
    """Raised when a caller requests a modality not present in a dataset."""


class BaseDatasetAdapter(ABC):
    """Common contract for dataset inspection, streaming, normalization, and validation."""

    dataset_id: str
    dataset_name: str
    dataset_version: str | None = None
    license_name: str
    attribution: str

    def __init__(self, peripherals_root: Path) -> None:
        self.peripherals_root = peripherals_root
        self._cached_metadata: DatasetMetadata | None = None

    @property
    @abstractmethod
    def source_dir(self) -> Path:
        """Absolute path to the dataset root inside peripherals/."""

    @property
    @abstractmethod
    def modality_availability(self) -> dict[str, ModalityStatus]:
        """Explicit availability map for logs, metrics, traces, incidents, schemas."""

    def _source_exists(self) -> bool:
        return self.source_dir.exists()

    @staticmethod
    def _count_files_and_bytes(target: Path) -> tuple[int, int]:
        if not target.exists():
            return 0, 0
        if target.is_file():
            return 1, target.stat().st_size
        count = 0
        total_bytes = 0
        for item in target.rglob("*"):
            if item.is_file() and ".git" not in item.parts and ".cache" not in item.parts:
                count += 1
                total_bytes += item.stat().st_size
        return count, total_bytes

    def _relative_source_path(self) -> str:
        try:
            return self.source_dir.relative_to(self.peripherals_root.parent).as_posix()
        except ValueError:
            return self.source_dir.as_posix()

    @staticmethod
    def _now_utc() -> datetime:
        return datetime.now(UTC)

    @abstractmethod
    def inspect(self) -> DatasetMetadata:
        """Inspect source files on disk read-only and return DatasetMetadata."""

    def get_metadata(self) -> DatasetMetadata:
        """Return cached or freshly inspected DatasetMetadata."""
        if self._cached_metadata is None:
            self._cached_metadata = self.inspect()
        return self._cached_metadata

    @abstractmethod
    def iter_records(
        self,
        modality: str,
        *,
        limit: int | None = None,
        offset: int = 0,
        case_id: str | None = None,
        tracker: DataQualityTracker | None = None,
    ) -> Iterator[BaseModel]:
        """Stream canonical records for ``modality`` without buffering the full dataset."""

    def normalize(
        self,
        modality: str,
        *,
        limit: int | None = 100,
        offset: int = 0,
        case_id: str | None = None,
    ) -> list[BaseModel]:
        """Return a bounded list of normalized records for ``modality``."""
        return list(
            self.iter_records(
                modality,
                limit=limit,
                offset=offset,
                case_id=case_id,
            )
        )

    def get_ground_truth(
        self,
        *,
        limit: int | None = None,
        case_id: str | None = None,
    ) -> list[CanonicalIncidentRecord]:
        """Return ground-truth incident records when supported by the dataset."""
        if self.modality_availability.get("incidents") == "NOT_AVAILABLE":
            return []
        return [
            rec
            for rec in self.iter_records("incidents", limit=limit, case_id=case_id)
            if isinstance(rec, CanonicalIncidentRecord)
        ]

    @abstractmethod
    def validate(
        self,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        """Run bounded validation across available modalities and emit ValidationReport."""

    @abstractmethod
    def get_statistics(self) -> DatasetStatistics:
        """Return structural statistics and per-modality availability."""
