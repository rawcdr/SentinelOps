"""Reproducible Phase 01 sample processing, validation, and benchmark runner."""

import json
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from app.config.settings import Settings
from app.data.services.ingestion_service import IngestionService


@dataclass(slots=True)
class RunMeasurement:
    """Actual observed execution metrics for one dataset/modality sample run."""

    dataset_id: str
    modality: str
    case_id: str | None
    run_mode: str
    records_written: int
    duration_seconds: float
    records_per_second: float
    peak_rss_mb: float
    output_bytes: int


def run_phase01_pipeline(sample_limit: int = 500) -> dict[str, Any]:
    """Execute bounded Phase 01 sample ingestion, schema export, and validation."""
    settings = Settings()
    periph = settings.resolved_peripherals_dir
    data_root = settings.resolved_data_dir
    svc = IngestionService(peripherals_root=periph, data_root=data_root)
    proc = psutil.Process()

    schemas = svc.export_canonical_schemas()
    raw_manifest = svc.write_raw_source_manifest()
    benchmarks = svc.generate_benchmark_manifests(seed=42)

    metadata_list = svc.registry.list_metadata(refresh=False)
    meta_out = data_root / "processed" / "metadata" / "datasets_metadata.json"
    meta_out.parent.mkdir(parents=True, exist_ok=True)
    meta_out.write_text(
        json.dumps([m.model_dump(mode="json") for m in metadata_list], indent=2),
        encoding="utf-8",
    )

    jobs: list[tuple[str, str, str | None]] = [
        ("loghub_hdfs", "logs", None),
        ("loghub_bgl", "logs", None),
        ("loghub_openstack", "logs", None),
        ("aiops_challenge_2020", "incidents", None),
        ("aiops_challenge_2020", "metrics", "2020_04_11"),
        ("aiops_challenge_2020", "traces", "2020_04_11"),
        ("rcaeval_re2", "incidents", None),
        ("rcaeval_re2", "metrics", "re2ob_checkoutservice_cpu_1"),
        ("rcaeval_re2", "logs", "re2ob_checkoutservice_cpu_1"),
        ("rcaeval_re2", "traces", "re2ob_checkoutservice_cpu_1"),
        ("aiopsarena", "incidents", "all"),
        ("aiopsarena", "logs", "single/case1"),
        ("aiopsarena", "metrics", "single/case1"),
        ("aiopsarena", "traces", "single/case1"),
    ]

    measurements: list[RunMeasurement] = []
    cpu_t0 = proc.cpu_times()
    wall_t0 = time.perf_counter()

    for dataset_id, modality, case_id in jobs:
        t0 = time.perf_counter()
        res = svc.ingest_sample(dataset_id, modality, limit=sample_limit, case_id=case_id)
        dt = max(time.perf_counter() - t0, 1e-6)
        rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        out_bytes = 0
        for key in ("parquet_path", "jsonl_path"):
            p_str = res.get(key)
            if p_str:
                p = Path(p_str)
                if p.exists():
                    out_bytes += p.stat().st_size
        n_rec = int(res["records_written"])
        measurements.append(
            RunMeasurement(
                dataset_id=dataset_id,
                modality=modality,
                case_id=case_id,
                run_mode="SAMPLE_RUN",
                records_written=n_rec,
                duration_seconds=round(dt, 4),
                records_per_second=round(n_rec / dt, 2),
                peak_rss_mb=rss_mb,
                output_bytes=out_bytes,
            )
        )

    validation_reports = {
        ds_id: svc.registry.get_adapter(ds_id).validate(sample_limit=200).model_dump(mode="json")
        for ds_id in svc.registry.list_dataset_ids()
    }

    wall_total = round(time.perf_counter() - wall_t0, 4)
    cpu_t1 = proc.cpu_times()
    cpu_total = round((cpu_t1.user - cpu_t0.user) + (cpu_t1.system - cpu_t0.system), 4)

    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "run_mode": "SAMPLE_RUN",
        "sample_limit_per_job": sample_limit,
        "schemas_exported": [p.name for p in schemas],
        "raw_manifest": str(raw_manifest),
        "benchmark_manifests": [p.name for p in benchmarks],
        "datasets_inspected": len(metadata_list),
        "total_source_files": sum(m.file_count for m in metadata_list),
        "total_source_bytes": sum(m.size_bytes for m in metadata_list),
        "wall_seconds": wall_total,
        "cpu_seconds": cpu_total,
        "peak_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
        "measurements": [asdict(m) for m in measurements],
        "validation_reports": validation_reports,
    }


if __name__ == "__main__":
    summary = run_phase01_pipeline(sample_limit=500)
    print(json.dumps(summary, indent=2))
