"""Metadata and live-telemetry preparation adapter for OpenTelemetry Demo."""

from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker


class OpenTelemetryDemoAdapter(BaseDatasetAdapter):
    """Repository inspection adapter for peripherals/OpenTelemetry-Demo/."""

    dataset_id = "opentelemetry_demo"
    dataset_name = "OpenTelemetry Demo (Astronomy Shop)"
    dataset_version = "main"
    license_name = "Apache License 2.0"
    attribution = "OpenTelemetry Authors (github.com/open-telemetry/opentelemetry-demo)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "OpenTelemetry-Demo"

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        return {
            "logs": "NOT_AVAILABLE",
            "metrics": "NOT_AVAILABLE",
            "traces": "NOT_AVAILABLE",
            "incidents": "NOT_AVAILABLE",
            "schemas": "AVAILABLE" if self._source_exists() else "NOT_AVAILABLE",
            "live_telemetry": "PARTIAL" if self._source_exists() else "NOT_AVAILABLE",
        }

    def _discover_compose_services(self) -> list[str]:
        compose_file = self.source_dir / "compose.yaml"
        if not compose_file.exists():
            return []
        services: list[str] = []
        in_services = False
        for line in compose_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("services:"):
                in_services = True
                continue
            if in_services:
                if line and not line.startswith(" "):
                    break
                if line.startswith("  ") and not line.startswith("    ") and line.strip().endswith(":"):
                    services.append(line.strip()[:-1])
        return services

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        services = self._discover_compose_services()
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["schemas", "live_telemetry"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            size_bytes=size_bytes,
            ingestion_status="METADATA_ONLY" if self._source_exists() else "UNAVAILABLE",
            validation_status="VALID" if services else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                f"Detected {len(services)} services in compose.yaml.",
                "Live Docker deployment is intentionally stopped in Phase 01 (resource constraint).",
                "OTLP HTTP/gRPC endpoints configured via otel-config.yml (/v1/logs, /v1/metrics, /v1/traces).",
            ],
        )
        self._cached_metadata = meta
        return meta

    def iter_records(
        self,
        modality: str,
        *,
        limit: int | None = None,
        offset: int = 0,
        case_id: str | None = None,
        tracker: DataQualityTracker | None = None,
    ) -> Iterator[BaseModel]:
        raise UnsupportedModalityError(
            f"{self.dataset_id} is a live telemetry environment currently offline (Phase 02+)"
        )

    def validate(
        self,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        tracker = DataQualityTracker(self.dataset_id, run_mode="VALIDATION_ONLY")
        services = self._discover_compose_services()
        if services:
            for svc in services:
                tracker.record_valid(svc)
        else:
            tracker.record_invalid("compose.yaml missing or empty services block")
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        services = self._discover_compose_services()
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            case_count=len(services),
            details={
                "compose_services": services,
                "otlp_pipelines": ["/v1/logs", "/v1/metrics", "/v1/traces"],
            },
        )
