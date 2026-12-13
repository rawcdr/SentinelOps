"""Adapter for AIOps Challenge 2020 (platform metrics, business KPIs, traces, fault records)."""

import csv
import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

from pydantic import BaseModel

from app.data.adapters.base import BaseDatasetAdapter, UnsupportedModalityError
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.normalization.trace_normalizer import normalize_duration, normalize_parent_span
from app.data.schemas.dataset_metadata import DatasetMetadata, ModalityStatus
from app.data.schemas.incident import CanonicalIncidentRecord
from app.data.schemas.metric_point import CanonicalMetricPoint
from app.data.schemas.trace import CanonicalTraceSpan
from app.data.schemas.validation import DatasetStatistics, ValidationReport
from app.data.validation.data_quality import DataQualityTracker
from app.data.validation.integrity_checks import validate_safe_identifier


class AIOpsChallenge2020Adapter(BaseDatasetAdapter):
    """Streaming adapter for peripherals/aiops-challenge-2020/extracted/."""

    dataset_id = "aiops_challenge_2020"
    dataset_name = "AIOps Challenge 2020"
    dataset_version = "data_release_v3.5"
    license_name = "Non-commercial research / classroom teaching only (AIOps Challenge 2020 terms)"
    attribution = "CCF International AIOps Challenge 2020 Organizers"

    @property
    def source_dir(self) -> Path:
        return self.peripherals_root / "aiops-challenge-2020"

    @property
    def _extracted_dir(self) -> Path:
        return self.source_dir / "extracted"

    @property
    def _data_dir(self) -> Path:
        return self._extracted_dir / "AIOps挑战赛数据"

    @property
    def _fault_csv(self) -> Path:
        return self._extracted_dir / "故障整理（预赛）.csv"

    @property
    def modality_availability(self) -> dict[str, ModalityStatus]:
        avail: ModalityStatus = "AVAILABLE" if self._extracted_dir.exists() else "NOT_AVAILABLE"
        return {
            "logs": "NOT_AVAILABLE",
            "metrics": avail,
            "traces": avail,
            "incidents": avail if self._fault_csv.exists() else "NOT_AVAILABLE",
            "schemas": "AVAILABLE" if (self._data_dir / "data_release_v3.5").exists() else "NOT_AVAILABLE",
        }

    def _daily_zips(self) -> list[Path]:
        if not self._data_dir.exists():
            return []
        return sorted(p for p in self._data_dir.glob("2020_*.zip") if p.is_file())

    def _resolve_daily_zip(self, case_id: str | None) -> Path | None:
        zips = self._daily_zips()
        if not zips:
            return None
        if case_id is None:
            return zips[0]
        safe_id = validate_safe_identifier(case_id)
        for zp in zips:
            if zp.stem == safe_id:
                return zp
        raise UnsupportedModalityError(f"Unknown AIOps Challenge 2020 daily archive: {case_id}")

    def inspect(self) -> DatasetMetadata:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        daily_names = [p.stem for p in self._daily_zips()]
        meta = DatasetMetadata(
            dataset_id=self.dataset_id,
            dataset_name=self.dataset_name,
            dataset_version=self.dataset_version,
            source_path=self._relative_source_path(),
            license=self.license_name,
            attribution=self.attribution,
            modalities=["metrics", "traces", "incidents", "schemas"],
            modality_availability=self.modality_availability,
            file_count=file_count,
            size_bytes=size_bytes,
            ingestion_status="NOT_INGESTED" if self._extracted_dir.exists() else "UNAVAILABLE",
            validation_status="NOT_VALIDATED" if self._extracted_dir.exists() else "UNAVAILABLE",
            last_inspected_at=self._now_utc(),
            notes=[
                f"Daily archives found ({len(daily_names)}): {', '.join(daily_names[:5])}...",
                "Includes platform KPIs (os_linux, db_oracle_11g, mw_redis, dcos_*), ESB KPIs, and traces.",
                "Restricted to non-commercial research/teaching per dataset license.",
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
            yield from self._iter_incidents(limit=limit, offset=offset, tracker=tracker)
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
        tracker: DataQualityTracker | None,
    ) -> Iterator[CanonicalIncidentRecord]:
        if not self._fault_csv.exists():
            return
        emitted = 0
        with self._fault_csv.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row_idx, row in enumerate(reader, start=1):
                if row_idx - 1 < offset:
                    continue
                raw_time = (row.get("log_time") or row.get("start_time") or "").strip()
                # Fault CSV timestamps in AIOps Challenge 2020 are recorded in China Standard Time (UTC+8)
                # whereas metric/trace epoch ms timestamps represent UTC instants.
                norm_ts = normalize_timestamp_utc(raw_time, default_tz="Asia/Shanghai") if raw_time else None
                fault_type = (row.get("fault_desrcibtion") or "").strip() or None
                entity = (row.get("name") or "").strip() or None
                container = (row.get("container") or "").strip() or None
                affected = [x for x in (entity, container) if x]
                scenario_id = f"fault_{row.get('index', row_idx)}"
                inc_id = build_deterministic_id(self.dataset_id, "fault_csv", str(row_idx))
                if tracker:
                    if norm_ts is not None and norm_ts.utc_dt is None:
                        tracker.record_invalid(
                            f"fault_csv:{row_idx} {norm_ts.error}",
                            timestamp_anomaly=True,
                        )
                        continue
                    if not tracker.record_valid(inc_id):
                        continue

                yield CanonicalIncidentRecord(
                    incident_id=inc_id,
                    source_dataset=self.dataset_id,
                    scenario_id=scenario_id,
                    start_time=norm_ts.utc_dt if norm_ts else None,
                    end_time=None,
                    affected_services=affected,
                    fault_type=fault_type,
                    fault_injection_time=norm_ts.utc_dt if norm_ts else None,
                    raw_fault_injection_time=raw_time or None,
                    ground_truth_root_cause=entity,
                    severity="UNKNOWN",
                    metadata={
                        "object": row.get("object"),
                        "kpi": row.get("kpi"),
                        "duration_raw": row.get("duration"),
                        "timezone_source": norm_ts.source_timezone if norm_ts else None,
                        "source_file": "故障整理（预赛）.csv",
                    },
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
        zp = self._resolve_daily_zip(case_id)
        if zp is None:
            return
        seen = 0
        emitted = 0
        with zipfile.ZipFile(zp) as zf:
            csv_members = [
                info.filename
                for info in zf.infolist()
                if info.file_size > 0
                and info.filename.endswith(".csv")
                and ("平台指标/" in info.filename or "业务指标/" in info.filename)
            ]
            for member in csv_members:
                with zf.open(member) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    is_esb = "业务指标/" in member
                    for row_idx, row in enumerate(reader, start=1):
                        if seen < offset:
                            seen += 1
                            continue
                        seen += 1
                        if is_esb:
                            norm_ts = normalize_timestamp_utc(row.get("startTime"))
                            val = parse_finite_float(row.get("avg_time"))
                            metric_name = "esb_avg_time"
                            unit = "ms"
                            service_name = (row.get("serviceName") or "").strip() or None
                            resource_id = service_name
                            attrs = {
                                "num": row.get("num"),
                                "succee_num": row.get("succee_num"),
                                "succee_rate": row.get("succee_rate"),
                            }
                        else:
                            norm_ts = normalize_timestamp_utc(row.get("timestamp"))
                            val = parse_finite_float(row.get("value"))
                            metric_name = (row.get("name") or "").strip() or "unknown"
                            unit = None
                            resource_id = (row.get("cmdb_id") or "").strip() or None
                            service_name = None
                            attrs = {
                                "itemid": row.get("itemid"),
                                "bomc_id": row.get("bomc_id"),
                            }

                        if norm_ts.utc_dt is None or val is None:
                            if tracker:
                                tracker.record_invalid(
                                    f"{member}:{row_idx} invalid ts or value",
                                    timestamp_anomaly=norm_ts.utc_dt is None,
                                    normalization_failure=val is None,
                                )
                            continue

                        metric_id = build_deterministic_id(self.dataset_id, zp.name, member, str(row_idx))
                        dedup_key = f"{member}|{norm_ts.raw_value}|{metric_name}|{resource_id}"
                        if tracker and not tracker.record_valid(dedup_key):
                            continue

                        yield CanonicalMetricPoint(
                            metric_id=metric_id,
                            timestamp=norm_ts.utc_dt,
                            raw_timestamp=norm_ts.raw_value,
                            source_dataset=self.dataset_id,
                            source_file=f"{zp.name}/{member}",
                            source_record_id=str(row_idx),
                            metric_name=metric_name,
                            metric_value=val,
                            metric_type="gauge",
                            unit=unit,
                            service_name=service_name,
                            host=None,
                            resource_id=resource_id,
                            attributes=attrs,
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
        zp = self._resolve_daily_zip(case_id)
        if zp is None:
            return
        seen = 0
        emitted = 0
        with zipfile.ZipFile(zp) as zf:
            trace_members = [
                info.filename
                for info in zf.infolist()
                if info.file_size > 0 and info.filename.endswith(".csv") and "调用链指标/" in info.filename
            ]
            for member in trace_members:
                with zf.open(member) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    for row_idx, row in enumerate(reader, start=1):
                        if seen < offset:
                            seen += 1
                            continue
                        seen += 1
                        norm_ts = normalize_timestamp_utc(row.get("startTime"))
                        dur = normalize_duration(row.get("elapsedTime"))
                        trace_id = (row.get("traceId") or "").strip()
                        span_id = (row.get("id") or "").strip()
                        if norm_ts.utc_dt is None or dur is None or not trace_id or not span_id:
                            if tracker:
                                tracker.record_invalid(
                                    f"{member}:{row_idx} invalid trace fields",
                                    timestamp_anomaly=norm_ts.utc_dt is None,
                                    normalization_failure=True,
                                )
                            continue

                        dedup_key = f"{trace_id}|{span_id}"
                        if tracker and not tracker.record_valid(dedup_key):
                            continue

                        service = (row.get("serviceName") or row.get("dsName") or "").strip() or None
                        yield CanonicalTraceSpan(
                            trace_id=trace_id,
                            span_id=span_id,
                            parent_span_id=normalize_parent_span(row.get("pid")),
                            timestamp=norm_ts.utc_dt,
                            raw_timestamp=norm_ts.raw_value,
                            duration=dur,
                            duration_unit="ms",
                            service_name=service,
                            operation_name=(row.get("callType") or "").strip() or None,
                            status=(row.get("success") or "").strip() or None,
                            attributes={
                                "cmdb_id": row.get("cmdb_id"),
                                "dsName": row.get("dsName"),
                                "callType": row.get("callType"),
                            },
                            source_dataset=self.dataset_id,
                            source_file=f"{zp.name}/{member}",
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
        per_mod = max(1, sample_limit // 3)
        list(self.iter_records("incidents", limit=per_mod, tracker=tracker))
        list(self.iter_records("metrics", limit=per_mod, case_id=case_id, tracker=tracker))
        list(self.iter_records("traces", limit=per_mod, case_id=case_id, tracker=tracker))
        return tracker.to_report(self.modality_availability)

    def get_statistics(self) -> DatasetStatistics:
        file_count, size_bytes = self._count_files_and_bytes(self.source_dir)
        daily_zips = [p.stem for p in self._daily_zips()]
        return DatasetStatistics(
            dataset_id=self.dataset_id,
            inspected_at=self._now_utc(),
            file_count=file_count,
            size_bytes=size_bytes,
            modality_statuses=self.modality_availability,
            case_count=len(daily_zips),
            details={"daily_archives": daily_zips},
        )
