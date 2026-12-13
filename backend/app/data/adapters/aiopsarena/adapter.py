"""Adapter for AIOpsArena single and complex fault scenario ZIPs."""

import csv
import io
import json
import re
import zipfile
from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.normalization.log_normalizer import normalize_log_message, normalize_severity
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.normalization.trace_normalizer import normalize_duration, normalize_parent_span
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.incident import CanonicalIncidentRecord
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.metric_point import CanonicalMetricPoint, MetricType
from app.data.schemas.trace import CanonicalTraceSpan
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker

_SEVERITY_PREFIX_RE = re.compile(r"^severity:([A-Za-z]+),message:(.*)$")


class AIOpsArenaAdapter(BaseDatasetAdapter):
    """Streaming adapter for peripherals/AIOpsArena/ single and complex scenario ZIPs."""

    dataset_id = "aiopsarena"
    dataset_name = "AIOpsArena"
    dataset_version = "main"
    license_name = "Open research dataset (github.com/AIOpsArena/dataset)"
    attribution = "AIOpsArena Contributors (Chaos Engineering AIOps Benchmark)"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "AIOpsArena"

    def _scenario_zips(self) -> dict[str, Path]:
        if not self._source_exists():
            return {}
        found: dict[str, Path] = {}
        for zp in sorted(self.source_dir.glob("*/*/Case-*.zip")):
            rel = zp.relative_to(self.source_dir).parent.as_posix()  # e.g. single/case1
            found[rel] = zp
        return found

    def _resolve_scenarios(self, case_id: str | None) -> list[tuple[str, Path]]:
        scenarios = self._scenario_zips()
        if not scenarios:
            return []
        if case_id is None:
            first_key = next(iter(scenarios))
            return [(first_key, scenarios[first_key])]
        if case_id == "all":
            return list(scenarios.items())
        if case_id not in scenarios:
            raise UnsupportedModalityError(f"Unknown AIOpsArena scenario: {case_id}")
        return [(case_id, scenarios[case_id])]

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        avail: ModalityStatus = "AVAILABLE" if self._scenario_zips() else "NOT_AVAILABLE"
        return {
            "logs": avail,
            "metrics": avail,
            "traces": avail,
            "incidents": avail,
            "schemas": "NOT_AVAILABLE",
        }

    @staticmethod
    def _is_valid_zip_member(name: str, file_size: int) -> bool:
        return file_size > 0 and "__MACOSX" not in name and not name.endswith(".DS_Store")

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        scenarios = sorted(self._scenario_zips().keys())
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["logs", "metrics", "traces", "incidents"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            record_count=len(scenarios),
            size_bytes=size_bytes,
            ingestion_status="NOT_INGESTED" if scenarios else "UNAVAILABLE",
            validation_status="NOT_VALIDATED" if scenarios else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                f"Scenarios: {', '.join(scenarios)}.",
                "Filters macOS __MACOSX/ and .DS_Store entries automatically during streaming.",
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
            yield from self._iter_incidents(limit=limit, offset=offset, case_id=case_id or "all", tracker=tracker)
            return
        if modality == "logs":
            yield from self._iter_logs(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        if modality == "metrics":
            yield from self._iter_metrics(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
            return
        if modality == "traces":
            yield from self._iter_traces(limit=limit, offset=offset, case_id=case_id, tracker=tracker)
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
        seen = 0
        emitted = 0
        for scen_id, zp in self._resolve_scenarios(case_id):
            with zipfile.ZipFile(zp) as zf:
                gt_name = next(
                    (
                        i.filename
                        for i in zf.infolist()
                        if self._is_valid_zip_member(i.filename, i.file_size)
                        and i.filename.endswith("groundtruth.json")
                    ),
                    None,
                )
                if gt_name is None:
                    continue
                payload = json.loads(zf.read(gt_name).decode("utf-8", errors="replace"))
                timestamps = payload.get("timestamp", [])
                services = payload.get("service", [])
                cmdb_ids = payload.get("cmdb_id", [])
                faults = payload.get("failure_type", [])
                durations = payload.get("duration", [])
                for idx, raw_ts in enumerate(timestamps):
                    if seen < offset:
                        seen += 1
                        continue
                    seen += 1
                    norm_ts = normalize_timestamp_utc(raw_ts)
                    svc = services[idx] if idx < len(services) else None
                    cmdb = cmdb_ids[idx] if idx < len(cmdb_ids) else None
                    ftype = faults[idx] if idx < len(faults) else None
                    dur_s = durations[idx] if idx < len(durations) else None
                    inc_id = build_deterministic_id(self.dataset_id, scen_id, str(idx), str(raw_ts))
                    if tracker and not tracker.record_valid(inc_id):
                        continue

                    yield CanonicalIncidentRecord(
                        incident_id=inc_id,
                        source_dataset=self.dataset_id,
                        scenario_id=f"{scen_id}#fault_{idx}",
                        start_time=norm_ts.utc_dt,
                        end_time=None,
                        affected_services=[x for x in (svc, cmdb) if x],
                        fault_type=ftype,
                        fault_injection_time=norm_ts.utc_dt,
                        raw_fault_injection_time=str(raw_ts),
                        ground_truth_root_cause=svc,
                        severity="UNKNOWN",
                        metadata={"duration_seconds": dur_s, "cmdb_id": cmdb, "scenario": scen_id},
                    )
                    emitted += 1
                    if limit is not None and emitted >= limit:
                        return

    def _iter_logs(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalLogEvent]:
        seen = 0
        emitted = 0
        for scen_id, zp in self._resolve_scenarios(case_id):
            with zipfile.ZipFile(zp) as zf:
                log_member = next(
                    (
                        i.filename
                        for i in zf.infolist()
                        if self._is_valid_zip_member(i.filename, i.file_size) and i.filename.endswith("log.csv")
                    ),
                    None,
                )
                if log_member is None:
                    continue
                with zf.open(log_member) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    for row_idx, row in enumerate(reader, start=1):
                        if seen < offset:
                            seen += 1
                            continue
                        seen += 1
                        norm_ts = normalize_timestamp_utc(row.get("date") or row.get("timestamp"))
                        raw_msg = row.get("message") or ""
                        if norm_ts.utc_dt is None:
                            if tracker:
                                tracker.record_invalid(
                                    f"{scen_id}/{log_member}:{row_idx} invalid ts",
                                    timestamp_anomaly=True,
                                )
                            continue

                        sev = "UNKNOWN"
                        m_sev = _SEVERITY_PREFIX_RE.match(raw_msg)
                        if m_sev:
                            sev = m_sev.group(1)

                        cmdb_id = (row.get("cmdb_id") or "").strip() or None
                        service = cmdb_id.rsplit("-", 1)[0] if cmdb_id and "-" in cmdb_id else cmdb_id
                        log_id = (row.get("log_id") or str(row_idx)).strip()
                        eid = build_deterministic_id(self.dataset_id, scen_id, log_id)
                        dedup_key = f"{scen_id}|{log_id}"
                        if tracker and not tracker.record_valid(dedup_key):
                            continue

                        yield CanonicalLogEvent(
                            event_id=eid,
                            timestamp=norm_ts.utc_dt,
                            raw_timestamp=norm_ts.raw_value,
                            source_timezone=norm_ts.source_timezone,
                            source_dataset=self.dataset_id,
                            source_file=f"{scen_id}/{log_member}",
                            source_record_id=log_id,
                            service_name=service,
                            host=cmdb_id,
                            severity=normalize_severity(sev),
                            component=cmdb_id,
                            message=raw_msg,
                            normalized_message=normalize_log_message(raw_msg),
                            attributes={"scenario": scen_id},
                        )
                        emitted += 1
                        if limit is not None and emitted >= limit:
                            return

    def _iter_metrics(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalMetricPoint]:
        seen = 0
        emitted = 0
        for scen_id, zp in self._resolve_scenarios(case_id):
            with zipfile.ZipFile(zp) as zf:
                metric_members = sorted(
                    i.filename
                    for i in zf.infolist()
                    if self._is_valid_zip_member(i.filename, i.file_size)
                    and "/metric/" in i.filename
                    and i.filename.endswith(".csv")
                )
                for member in metric_members:
                    with zf.open(member) as raw:
                        reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                        for row_idx, row in enumerate(reader, start=1):
                            if seen < offset:
                                seen += 1
                                continue
                            seen += 1
                            norm_ts = normalize_timestamp_utc(row.get("timestamp"))
                            val = parse_finite_float(row.get("value"))
                            if norm_ts.utc_dt is None or val is None:
                                if tracker:
                                    tracker.record_invalid(
                                        f"{scen_id}/{member}:{row_idx} invalid metric",
                                        timestamp_anomaly=norm_ts.utc_dt is None,
                                        normalization_failure=val is None,
                                    )
                                continue
                            kpi = (row.get("kpi_name") or "").strip() or "unknown"
                            cmdb = (row.get("cmdb_id") or "").strip() or None
                            kpi_base = kpi.lower().split(".", 1)[0].removesuffix(".-")
                            metric_type: MetricType = (
                                "counter" if kpi_base.endswith(("_total", "_count", "_sum")) else "gauge"
                            )
                            clean_cmdb = cmdb.removeprefix("observe.") if cmdb else ""
                            svc_name = clean_cmdb.split(".", 1)[0].rsplit("-", 1)[0] if clean_cmdb else None
                            mid = build_deterministic_id(self.dataset_id, scen_id, member, str(row_idx))
                            dedup_key = f"{scen_id}|{member}|{norm_ts.raw_value}|{cmdb}|{kpi}"
                            if tracker and not tracker.record_valid(dedup_key):
                                continue

                            yield CanonicalMetricPoint(
                                metric_id=mid,
                                timestamp=norm_ts.utc_dt,
                                raw_timestamp=norm_ts.raw_value,
                                source_dataset=self.dataset_id,
                                source_file=f"{scen_id}/{member}",
                                source_record_id=str(row_idx),
                                metric_name=kpi,
                                metric_value=val,
                                metric_type=metric_type,
                                unit=None,
                                service_name=svc_name,
                                host=None,
                                resource_id=cmdb,
                                attributes={"scenario": scen_id, "raw_metric_type": metric_type},
                            )
                            emitted += 1
                            if limit is not None and emitted >= limit:
                                return

    def _iter_traces(
        self,
        *,
        limit: int | None,
        offset: int,
        case_id: str | None,
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalTraceSpan]:
        seen = 0
        emitted = 0
        for scen_id, zp in self._resolve_scenarios(case_id):
            with zipfile.ZipFile(zp) as zf:
                trace_member = next(
                    (
                        i.filename
                        for i in zf.infolist()
                        if self._is_valid_zip_member(i.filename, i.file_size) and i.filename.endswith("trace.csv")
                    ),
                    None,
                )
                if trace_member is None:
                    continue
                with zf.open(trace_member) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    for row_idx, row in enumerate(reader, start=1):
                        if seen < offset:
                            seen += 1
                            continue
                        seen += 1
                        norm_ts = normalize_timestamp_utc(row.get("timestamp"))
                        dur = normalize_duration(row.get("duration"))
                        trace_id = (row.get("trace_id") or "").strip()
                        span_id = (row.get("span_id") or "").strip()
                        if norm_ts.utc_dt is None or dur is None or not trace_id or not span_id:
                            if tracker:
                                tracker.record_invalid(
                                    f"{scen_id}/{trace_member}:{row_idx} invalid trace",
                                    timestamp_anomaly=norm_ts.utc_dt is None,
                                    normalization_failure=True,
                                )
                            continue
                        dedup_key = f"{scen_id}|{trace_id}|{span_id}"
                        if tracker and not tracker.record_valid(dedup_key):
                            continue

                        yield CanonicalTraceSpan(
                            trace_id=trace_id,
                            span_id=span_id,
                            parent_span_id=normalize_parent_span(row.get("parent_span")),
                            timestamp=norm_ts.utc_dt,
                            raw_timestamp=norm_ts.raw_value,
                            duration=dur,
                            duration_unit="us",
                            service_name=(row.get("cmdb_id") or "").strip() or None,
                            operation_name=(row.get("operation_name") or "").strip() or None,
                            status=(row.get("status_code") or "").strip() or None,
                            attributes={"type": row.get("type"), "scenario": scen_id},
                            source_dataset=self.dataset_id,
                            source_file=f"{scen_id}/{trace_member}",
                            source_record_id=str(row_idx),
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
        list(self.iter_records("logs", limit=per_mod, case_id=case_id, tracker=tracker))
        list(self.iter_records("metrics", limit=per_mod, case_id=case_id, tracker=tracker))
        list(self.iter_records("traces", limit=per_mod, case_id=case_id, tracker=tracker))
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        scenarios = sorted(self._scenario_zips().keys())
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            case_count=len(scenarios),
            details={"scenarios": scenarios},
        )
