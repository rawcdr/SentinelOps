"""Adapter for RCAEval RE2 benchmark suite (re2ob, re2ss, re2tt Parquet cases)."""

from collections.abc import Iterator
from pathlib import Path

import pyarrow.parquet as pq
from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.normalization.trace_normalizer import normalize_duration, normalize_parent_span
from app.data.processing.streaming import iter_parquet_batches
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.incident import CanonicalIncidentRecord
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.metric_point import CanonicalMetricPoint
from app.data.schemas.trace import CanonicalTraceSpan
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker
from app.data.validation.integrity_checks import ensure_within_directory, validate_safe_identifier


class RCAEvalRE2Adapter(BaseDatasetAdapter):
    """Case-oriented streaming adapter for peripherals/RCAEval/RE2/."""

    dataset_id = "rcaeval_re2"
    dataset_name = "RCAEval RE2"
    dataset_version = "RE2 (HF 8b6c06a)"
    license_name = "MIT License"
    attribution = "Pham et al., RCAEval (WWW 2025, arXiv:2412.17015)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "RCAEval" / "RE2"

    @property
    def _cases_parquet(self) -> Path:
        return self.source_dir / "cases.parquet"

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        if not self._source_exists():
            return {
                "logs": "NOT_AVAILABLE",
                "metrics": "NOT_AVAILABLE",
                "traces": "NOT_AVAILABLE",
                "incidents": "NOT_AVAILABLE",
                "schemas": "NOT_AVAILABLE",
            }
        return {
            "logs": "PARTIAL",  # 269/270 cases have logs.parquet
            "metrics": "AVAILABLE",
            "traces": "PARTIAL",  # re2ss lacks traces.parquet (180/270 cases have traces)
            "incidents": "AVAILABLE" if self._cases_parquet.exists() else "NOT_AVAILABLE",
            "schemas": "NOT_AVAILABLE",
        }

    def list_cases(self) -> list[str]:
        """Return sorted RE2 case directory names present on disk."""
        if not self._source_exists():
            return []
        return sorted(p.name for p in self.source_dir.iterdir() if p.is_dir() and p.name.startswith("re2"))

    def _resolve_case_dir(self, case_id: str | None) -> Path | None:
        cases = self.list_cases()
        if not cases:
            return None
        chosen = cases[0] if case_id is None else validate_safe_identifier(case_id)
        if chosen not in cases:
            raise UnsupportedModalityError(f"Unknown RCAEval RE2 case_id: {case_id}")
        return ensure_within_directory(self.source_dir, self.source_dir / chosen)

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        cases = self.list_cases()
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["metrics", "logs", "traces", "incidents"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            record_count=len(cases),
            size_bytes=size_bytes,
            ingestion_status="NOT_INGESTED" if self._source_exists() else "UNAVAILABLE",
            validation_status="NOT_VALIDATED" if self._source_exists() else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                f"Detected {len(cases)} RE2 case directories (re2ob, re2ss, re2tt).",
                "re2ss (Sock Shop) does not include traces.parquet; reported as PARTIAL across suite.",
                "Some re2tt cases omit logs.parquet; adapter streams per-case lazily via PyArrow.",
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
        if modality == "incidents":
            yield from self._iter_incidents(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        if modality == "metrics":
            yield from self._iter_case_metrics(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        if modality == "logs":
            yield from self._iter_case_logs(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        if modality == "traces":
            yield from self._iter_case_traces(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        raise UnsupportedModalityError(f"{self.dataset_id} does not support modality={modality}")

    def _iter_incidents(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalIncidentRecord]:
        if not self._cases_parquet.exists():
            return
        table = pq.read_table(self._cases_parquet)
        emitted = 0
        seen = 0
        for row in table.to_pylist():
            if row.get("suite") != "RE2":
                continue
            cname = str(row["case"])
            if case_id is not None and cname != case_id:
                continue
            if seen < offset:
                seen += 1
                continue
            seen += 1
            inj = normalize_timestamp_utc(row.get("inject_time"))
            start = normalize_timestamp_utc(row.get("time_start"))
            end = normalize_timestamp_utc(row.get("time_end"))
            inc_id = build_deterministic_id(self.dataset_id, cname)
            if tracker and not tracker.record_valid(inc_id):
                continue

            rc_service = row.get("root_cause_service")
            yield CanonicalIncidentRecord(
                incident_id=inc_id,
                source_dataset=self.dataset_id,
                scenario_id=cname,
                start_time=start.utc_dt,
                end_time=end.utc_dt,
                affected_services=[str(rc_service)] if rc_service else [],
                fault_type=str(row.get("fault")) if row.get("fault") else None,
                fault_injection_time=inj.utc_dt,
                raw_fault_injection_time=inj.raw_value,
                ground_truth_root_cause=str(rc_service) if rc_service else None,
                severity="UNKNOWN",
                metadata={
                    "dataset": row.get("dataset"),
                    "system": row.get("system_name"),
                    "fault_description": row.get("fault_description"),
                    "has_logs": row.get("has_logs"),
                    "has_traces": row.get("has_traces"),
                },
            )
            emitted += 1
            if limit is not None and emitted >= limit:
                return

    def _iter_case_metrics(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalMetricPoint]:
        cdir = self._resolve_case_dir(case_id)
        if cdir is None:
            return
        mpath = cdir / "metrics.parquet"
        if not mpath.exists():
            raise UnsupportedModalityError(f"{cdir.name} lacks metrics.parquet")

        seen = 0
        emitted = 0
        for batch in iter_parquet_batches(mpath, batch_size=256):
            for row_idx, row in enumerate(batch, start=1):
                norm_ts = normalize_timestamp_utc(row.get("time"))  # type: ignore[arg-type]
                if norm_ts.utc_dt is None:
                    if tracker:
                        tracker.record_invalid(
                            f"{cdir.name}/metrics.parquet:{row_idx} invalid time",
                            timestamp_anomaly=True,
                        )
                    continue
                for col, raw_val in row.items():
                    if col == "time":
                        continue
                    if seen < offset:
                        seen += 1
                        continue
                    seen += 1
                    val = parse_finite_float(raw_val)
                    if val is None:
                        if tracker:
                            tracker.record_invalid(
                                f"{cdir.name}/metrics.parquet:{col} non-finite value",
                                normalization_failure=True,
                            )
                        continue
                    service = col.rsplit("_", 1)[0] if "_" in col else None
                    mid = build_deterministic_id(self.dataset_id, cdir.name, str(norm_ts.raw_value), col)
                    dedup_key = f"{cdir.name}|{norm_ts.raw_value}|{col}"
                    if tracker and not tracker.record_valid(dedup_key):
                        continue

                    yield CanonicalMetricPoint(
                        metric_id=mid,
                        timestamp=norm_ts.utc_dt,
                        raw_timestamp=norm_ts.raw_value,
                        source_dataset=self.dataset_id,
                        source_file=f"{cdir.name}/metrics.parquet",
                        source_record_id=f"{row_idx}:{col}",
                        metric_name=col,
                        metric_value=val,
                        metric_type="gauge",
                        unit=None,
                        service_name=service,
                        host=None,
                        resource_id=service,
                        attributes={"case_id": cdir.name},
                    )
                    emitted += 1
                    if limit is not None and emitted >= limit:
                        return

    def _iter_case_logs(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalLogEvent]:
        cdir = self._resolve_case_dir(case_id)
        if cdir is None:
            return
        lpath = cdir / "logs.parquet"
        if not lpath.exists():
            raise UnsupportedModalityError(f"{cdir.name} does not contain logs.parquet (NOT_AVAILABLE)")

        seen = 0
        emitted = 0
        for batch in iter_parquet_batches(lpath, columns=["timestamp", "container_name", "message"], batch_size=1024):
            for row in batch:
                if seen < offset:
                    seen += 1
                    continue
                seen += 1
                norm_ts = normalize_timestamp_utc(row.get("timestamp"))  # type: ignore[arg-type]
                msg = str(row.get("message") or "")
                container = str(row.get("container_name") or "").strip() or None
                if norm_ts.utc_dt is None:
                    if tracker:
                        tracker.record_invalid(
                            f"{cdir.name}/logs.parquet:{seen} invalid timestamp",
                            timestamp_anomaly=True,
                        )
                    continue

                eid = build_deterministic_id(self.dataset_id, cdir.name, "logs", str(seen))
                dedup_key = f"{cdir.name}|{seen}|{norm_ts.raw_value}|{container}|{msg}"
                if tracker and not tracker.record_valid(dedup_key):
                    continue

                yield CanonicalLogEvent(
                    event_id=eid,
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=norm_ts.raw_value,
                    source_timezone=norm_ts.source_timezone,
                    source_dataset=self.dataset_id,
                    source_file=f"{cdir.name}/logs.parquet",
                    source_record_id=str(seen),
                    service_name=container,
                    host=container,
                    severity="UNKNOWN",
                    component=container,
                    message=msg,
                    normalized_message=" ".join(msg.split()),
                    anomaly_label=None,
                    attributes={"case_id": cdir.name},
                )
                emitted += 1
                if limit is not None and emitted >= limit:
                    return

    def _iter_case_traces(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalTraceSpan]:
        cdir = self._resolve_case_dir(case_id)
        if cdir is None:
            return
        tpath = cdir / "traces.parquet"
        if not tpath.exists():
            raise UnsupportedModalityError(f"{cdir.name} does not contain traces.parquet (NOT_AVAILABLE)")

        cols = [
            "traceID",
            "spanID",
            "parentSpanID",
            "serviceName",
            "operationName",
            "startTime",
            "duration",
            "statusCode",
        ]
        seen = 0
        emitted = 0
        for batch in iter_parquet_batches(tpath, columns=cols, batch_size=1024):
            for row in batch:
                if seen < offset:
                    seen += 1
                    continue
                seen += 1
                norm_ts = normalize_timestamp_utc(row.get("startTime"))  # type: ignore[arg-type]
                dur = normalize_duration(row.get("duration"))
                trace_id = str(row.get("traceID") or "").strip()
                span_id = str(row.get("spanID") or "").strip()
                if norm_ts.utc_dt is None or dur is None or not trace_id or not span_id:
                    if tracker:
                        tracker.record_invalid(
                            f"{cdir.name}/traces.parquet:{seen} invalid trace row",
                            timestamp_anomaly=norm_ts.utc_dt is None,
                            normalization_failure=True,
                        )
                    continue

                dedup_key = f"{cdir.name}|{trace_id}|{span_id}"
                if tracker and not tracker.record_valid(dedup_key):
                    continue

                yield CanonicalTraceSpan(
                    trace_id=trace_id,
                    span_id=span_id,
                    parent_span_id=normalize_parent_span(row.get("parentSpanID")),
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=norm_ts.raw_value,
                    duration=dur,
                    duration_unit="us",
                    service_name=str(row.get("serviceName") or "").strip() or None,
                    operation_name=str(row.get("operationName") or "").strip() or None,
                    status=str(row.get("statusCode")) if row.get("statusCode") is not None else None,
                    attributes={"case_id": cdir.name},
                    source_dataset=self.dataset_id,
                    source_file=f"{cdir.name}/traces.parquet",
                    source_record_id=str(seen),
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
        per_mod = max(1, sample_limit // 4)
        list(self.iter_records("incidents", limit=per_mod, case_id=case_id, tracker=tracker))
        cdir = self._resolve_case_dir(case_id)
        if cdir is not None:
            list(self.iter_records("metrics", limit=per_mod, case_id=cdir.name, tracker=tracker))
            if (cdir / "logs.parquet").exists():
                list(self.iter_records("logs", limit=per_mod, case_id=cdir.name, tracker=tracker))
            if (cdir / "traces.parquet").exists():
                list(self.iter_records("traces", limit=per_mod, case_id=cdir.name, tracker=tracker))
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        cases = self.list_cases()
        counts_by_system = {
            prefix: sum(1 for c in cases if c.startswith(prefix)) for prefix in ("re2ob", "re2ss", "re2tt")
        }
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            case_count=len(cases),
            details={"cases_by_system": counts_by_system},
        )
