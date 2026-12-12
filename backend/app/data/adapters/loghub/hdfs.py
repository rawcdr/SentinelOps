"""Adapter for LogHub HDFS_v1 (streaming from HDFS_v1.zip without extraction)."""

import csv
import io
import re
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

_HDFS_LINE_RE = re.compile(r"^(\d{6}\s+\d{6})\s+(\d+)\s+(\S+)\s+([^:]+):\s*(.*)$")
_BLOCK_ID_RE = re.compile(r"\b(blk_-?\d+)\b")


class HDFSAdapter(BaseDatasetAdapter):
    """Streaming adapter for peripherals/loghub/HDFS_v1.zip."""

    dataset_id = "loghub_hdfs"
    dataset_name = "LogHub HDFS_v1"
    dataset_version = "v1"
    license_name = "Research / academic benchmark (see LogHub & SOSP 2009 terms)"
    attribution = "Xu et al. (SOSP 2009); Zhu et al., LogHub (ISSRE 2023)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "loghub" / "HDFS_v1.zip"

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
        zip_entries = 0
        if self._source_exists():
            with zipfile.ZipFile(self.source_dir) as zf:
                zip_entries = len(zf.infolist())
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
                f"Zip archive entries: {zip_entries} (HDFS.log + preprocessed/ CSV/NPZ).",
                "Raw timestamps lack timezone offset; preserved with source_timezone='UNSPECIFIED'.",
                "Block-level labels loaded from preprocessed/anomaly_label.csv.",
            ],
        )
        self._cached_metadata = meta
        return meta

    def _load_block_labels(self, zf: zipfile.ZipFile) -> dict[str, str]:
        labels: dict[str, str] = {}
        with zf.open("preprocessed/anomaly_label.csv") as raw:
            reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
            for row in reader:
                blk = (row.get("BlockId") or "").strip()
                lbl = (row.get("Label") or "").strip()
                if blk:
                    labels[blk] = lbl
        return labels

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
        with zipfile.ZipFile(self.source_dir) as zf:
            block_labels = self._load_block_labels(zf)
            with zf.open("HDFS.log") as raw_stream:
                text_stream = io.TextIOWrapper(raw_stream, encoding="utf-8", errors="replace")
                for line_no, raw_line in enumerate(text_stream, start=1):
                    if line_no - 1 < offset:
                        continue
                    line = raw_line.rstrip("\r\n")
                    if not line:
                        if tracker:
                            tracker.record_skipped()
                        continue
                    match = _HDFS_LINE_RE.match(line)
                    if not match:
                        if tracker:
                            tracker.record_invalid(
                                f"HDFS.log:{line_no} malformed line",
                                normalization_failure=True,
                            )
                        continue
                    raw_ts, pid, level, component, msg = match.groups()
                    norm_ts = normalize_timestamp_utc(raw_ts)
                    if norm_ts.utc_dt is None:
                        if tracker:
                            tracker.record_invalid(
                                f"HDFS.log:{line_no} {norm_ts.error}",
                                timestamp_anomaly=True,
                            )
                        continue

                    blk_match = _BLOCK_ID_RE.search(msg)
                    block_id = blk_match.group(1) if blk_match else None
                    raw_label = block_labels.get(block_id) if block_id else None
                    event_id = build_deterministic_id(self.dataset_id, "HDFS.log", str(line_no))
                    dedup_key = f"{norm_ts.raw_value}|{component}|{msg}"
                    if tracker:
                        missing_opt = [
                            name for name, val in [("block_id", block_id), ("raw_label", raw_label)] if val is None
                        ]
                        if not tracker.record_valid(dedup_key, missing_opt):
                            continue

                    yield CanonicalLogEvent(
                        event_id=event_id,
                        timestamp=norm_ts.utc_dt,
                        raw_timestamp=norm_ts.raw_value,
                        source_timezone=norm_ts.source_timezone,
                        source_dataset=self.dataset_id,
                        source_file="HDFS.log",
                        source_record_id=str(line_no),
                        service_name="hdfs",
                        host=None,
                        severity=normalize_severity(level),
                        component=component,
                        message=msg,
                        normalized_message=normalize_log_message(msg),
                        template_id=None,
                        anomaly_label=normalize_anomaly_label(raw_label),
                        raw_label=raw_label,
                        trace_id=None,
                        span_id=None,
                        attributes={"pid": pid, "block_id": block_id},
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
        entries: list[str] = []
        if self._source_exists():
            with zipfile.ZipFile(self.source_dir) as zf:
                entries = [i.filename for i in zf.infolist()]
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            details={"archive_entries": entries},
        )
