"""Metadata and protobuf schema adapter for Google Cluster Trace documentation."""

import re
from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker

_PROTO_MSG_RE = re.compile(r"^\s*message\s+([A-Za-z0-9_]+)\s*\{", re.MULTILINE)


class GoogleClusterTraceAdapter(BaseDatasetAdapter):
    """Schema/metadata-only adapter for peripherals/Google-Cluster-Trace/."""

    dataset_id = "google_cluster_trace"
    dataset_name = "Google Cluster Trace (ClusterData2019 Docs & Schemas)"
    dataset_version = "v3 (2019 Borg trace schema)"
    license_name = "Apache 2.0 / Google Cluster Data terms"
    attribution = "Google LLC (github.com/google/cluster-data)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "Google-Cluster-Trace"

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        return {
            "logs": "NOT_AVAILABLE",
            "metrics": "NOT_AVAILABLE",
            "traces": "NOT_AVAILABLE",
            "incidents": "NOT_AVAILABLE",
            "schemas": "AVAILABLE" if self._source_exists() else "NOT_AVAILABLE",
        }

    def _proto_messages(self) -> list[str]:
        proto = self.source_dir / "clusterdata_trace_format_v3.proto"
        if not proto.exists():
            return []
        text = proto.read_text(encoding="utf-8", errors="replace")
        return _PROTO_MSG_RE.findall(text)

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        msgs = self._proto_messages()
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["schemas"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            size_bytes=size_bytes,
            ingestion_status="METADATA_ONLY" if self._source_exists() else "UNAVAILABLE",
            validation_status="VALID" if msgs else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                "Full ClusterData2019 (~2.4 TiB compressed) is accessed via BigQuery, not stored locally.",
                f"Protobuf v3 messages: {', '.join(msgs)}.",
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
            f"{self.dataset_id} only contains documentation and protobuf schemas locally (NOT_AVAILABLE)"
        )

    def validate(
        self,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        tracker = DataQualityTracker(self.dataset_id, run_mode="VALIDATION_ONLY")
        proto = self.source_dir / "clusterdata_trace_format_v3.proto"
        if proto.exists():
            for msg_name in self._proto_messages():
                tracker.record_valid(msg_name)
        else:
            tracker.record_invalid("Missing clusterdata_trace_format_v3.proto")
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            details={
                "proto_messages": self._proto_messages(),
                "access_method": "Google BigQuery (sampled queries planned for later phase)",
            },
        )
