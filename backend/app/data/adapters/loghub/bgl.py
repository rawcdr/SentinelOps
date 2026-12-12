"""Adapter for LogHub BGL supercomputer logs (streaming from BGL.zip)."""

import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.normalization.log_normalizer import (
    normalize_anomaly_label,
    normalize_log_message,
    normalize_severity,
)
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker


class BGLAdapter(BaseDatasetAdapter):
    """Streaming adapter for peripherals/loghub/BGL.zip."""

    dataset_id = "loghub_bgl"
    dataset_name = "LogHub BGL"
    dataset_version = "v1"
    license_name = "Open research dataset (USENIX CFDR / LogHub)"
    attribution = "Oliner & Stearley (DSN 2007); Zhu et al., LogHub (ISSRE 2023)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "loghub" / "BGL.zip"

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        avail: ModalityStatus = "AVAILABLE" if self._source_exists() else "NOT_AVAILABLE"
        return {
            "logs": avail,
            "metrics": "NOT_AVAILABLE",
            "traces": "NOT_AVAILABLE",
            "incidents": "NOT_AVAILABLE",
            "schemas": "NOT_AVAILABLE",
        }

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["logs"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            size_bytes=size_bytes,
            ingestion_status="NOT_INGESTED" if self._source_exists() else "UNAVAILABLE",
            validation_status="NOT_VALIDATED" if self._source_exists() else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                "Contains BGL.log (743 MB uncompressed) and README.md inside BGL.zip.",
                "First token '-' indicates NORMAL; any other tag indicates an alert category.",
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
        if modality != "logs":
            raise UnsupportedModalityError(f"{self.dataset_id} does not support modality={modality}")
        if not self._source_exists():
            return

        emitted = 0
        with zipfile.ZipFile(self.source_dir) as zf, zf.open("BGL.log") as raw_stream:
            text_stream = io.TextIOWrapper(raw_stream, encoding="utf-8", errors="replace")
            for line_no, raw_line in enumerate(text_stream, start=1):
                if line_no - 1 < offset:
                    continue
                line = raw_line.rstrip("\r\n")
                if not line:
                    if tracker:
                        tracker.record_skipped()
                    continue

                parts = line.split(maxsplit=9)
                if len(parts) < 10:
                    if tracker:
                        tracker.record_invalid(
                            f"BGL.log:{line_no} expected >=10 fields",
                            normalization_failure=True,
                        )
                    continue

                alert_tag, epoch_s, _date_s, node, precise_ts, _node2, fac, subsys, lvl, msg = parts
                norm_ts = normalize_timestamp_utc(epoch_s)
                if norm_ts.utc_dt is None:
                    norm_ts = normalize_timestamp_utc(precise_ts)
                if norm_ts.utc_dt is None:
                    if tracker:
                        tracker.record_invalid(
                            f"BGL.log:{line_no} {norm_ts.error}",
                            timestamp_anomaly=True,
                        )
                    continue

                event_id = build_deterministic_id(self.dataset_id, "BGL.log", str(line_no))
                dedup_key = f"{precise_ts}|{node}|{subsys}|{msg}"
                if tracker and not tracker.record_valid(dedup_key):
                    continue

                yield CanonicalLogEvent(
                    event_id=event_id,
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=precise_ts,
                    source_timezone=norm_ts.source_timezone,
                    source_dataset=self.dataset_id,
                    source_file="BGL.log",
                    source_record_id=str(line_no),
                    service_name=None,
                    host=None if node == "-" else node,
                    severity=normalize_severity(lvl),
                    component=f"{fac}.{subsys}",
                    message=msg,
                    normalized_message=normalize_log_message(msg),
                    template_id=None,
                    anomaly_label=normalize_anomaly_label(alert_tag),
                    raw_label=alert_tag,
                    trace_id=None,
                    span_id=None,
                    attributes={"epoch_seconds": epoch_s, "facility": fac, "subsystem": subsys},
                )
                emitted += 1
                if limit is not None and emitted >= limit:
                    break

    def validate(
        self,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        tracker = DataQualityTracker(self.dataset_id, run_mode="SAMPLE_RUN")
        list(self.iter_records("logs", limit=sample_limit, tracker=tracker))
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            details={"archive": "BGL.zip"},
        )
