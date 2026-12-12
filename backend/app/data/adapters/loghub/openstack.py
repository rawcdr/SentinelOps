"""Adapter for LogHub OpenStack logs (streaming from OpenStack.tar.gz)."""

import io
import re
import tarfile
from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.normalization.log_normalizer import normalize_log_message, normalize_severity
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.log_event import AnomalyLabel, CanonicalLogEvent
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker

_OS_LINE_RE = re.compile(
    r"^(\S+)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+" r"(?:\[([^\]]*)\]\s+)?(.*)$"
)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)


class OpenStackAdapter(BaseDatasetAdapter):
    """Streaming adapter for peripherals/loghub/OpenStack.tar.gz."""

    dataset_id = "loghub_openstack"
    dataset_name = "LogHub OpenStack"
    dataset_version = "v1"
    license_name = "Open research dataset (LogHub)"
    attribution = "Du et al. (CCS 2017); Zhu et al., LogHub (ISSRE 2023)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "loghub" / "OpenStack.tar.gz"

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
                "Contains openstack_normal1.log, openstack_normal2.log, openstack_abnormal.log.",
                "Anomalous VM instance IDs are read from anomaly_labels.txt.",
            ],
        )
        self._cached_metadata = meta
        return meta

    def _read_anomalous_vms(self, tf: tarfile.TarFile) -> set[str]:
        member = tf.extractfile("anomaly_labels.txt")
        if member is None:
            return set()
        text = member.read().decode("utf-8", errors="replace")
        return set(_UUID_RE.findall(text))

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

        log_files = [
            "openstack_normal1.log",
            "openstack_normal2.log",
            "openstack_abnormal.log",
        ]
        if case_id:
            if case_id not in log_files:
                raise UnsupportedModalityError(f"Unknown OpenStack log member: {case_id}")
            log_files = [case_id]

        seen_global = 0
        emitted = 0
        with tarfile.open(self.source_dir, "r:gz") as tf:
            anomalous_vms = self._read_anomalous_vms(tf)
            existing_names = set(tf.getnames())
            for fname in log_files:
                if fname not in existing_names:
                    continue
                raw_file = tf.extractfile(fname)
                if raw_file is None:
                    continue
                text_stream = io.TextIOWrapper(raw_file, encoding="utf-8", errors="replace")
                for line_no, raw_line in enumerate(text_stream, start=1):
                    if seen_global < offset:
                        seen_global += 1
                        continue
                    seen_global += 1
                    line = raw_line.rstrip("\r\n")
                    if not line:
                        if tracker:
                            tracker.record_skipped()
                        continue

                    match = _OS_LINE_RE.match(line)
                    if not match:
                        if tracker:
                            tracker.record_invalid(
                                f"{fname}:{line_no} malformed OpenStack line",
                                normalization_failure=True,
                            )
                        continue

                    file_tag, raw_ts, pid, level, component, req_ctx, msg = match.groups()
                    norm_ts = normalize_timestamp_utc(raw_ts)
                    if norm_ts.utc_dt is None:
                        if tracker:
                            tracker.record_invalid(
                                f"{fname}:{line_no} {norm_ts.error}",
                                timestamp_anomaly=True,
                            )
                        continue

                    vm_matches = set(_UUID_RE.findall(msg))
                    if fname.startswith("openstack_normal"):
                        label: AnomalyLabel = "NORMAL"
                    elif vm_matches & anomalous_vms:
                        label = "ANOMALY"
                    else:
                        label = "UNKNOWN"

                    event_id = build_deterministic_id(self.dataset_id, fname, str(line_no))
                    dedup_key = f"{fname}|{raw_ts}|{pid}|{msg}"
                    if tracker and not tracker.record_valid(dedup_key):
                        continue

                    yield CanonicalLogEvent(
                        event_id=event_id,
                        timestamp=norm_ts.utc_dt,
                        raw_timestamp=norm_ts.raw_value,
                        source_timezone=norm_ts.source_timezone,
                        source_dataset=self.dataset_id,
                        source_file=fname,
                        source_record_id=str(line_no),
                        service_name="openstack-nova",
                        host=None,
                        severity=normalize_severity(level),
                        component=component,
                        message=msg,
                        normalized_message=normalize_log_message(msg),
                        template_id=None,
                        anomaly_label=label,
                        raw_label="abnormal_vm" if label == "ANOMALY" else fname,
                        trace_id=None,
                        span_id=None,
                        attributes={
                            "log_file_tag": file_tag,
                            "pid": pid,
                            "request_context": req_ctx,
                        },
                    )
                    emitted += 1
                    if limit is not None and emitted >= limit:
                        return

    def validate(
        self,
        *,
        sample_limit: int = 100,
        case_id: str | None = None,
    ) -> ValidationReport:
        tracker = DataQualityTracker(self.dataset_id, run_mode="SAMPLE_RUN")
        list(self.iter_records("logs", limit=sample_limit, case_id=case_id, tracker=tracker))
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            details={"archive": "OpenStack.tar.gz"},
        )
