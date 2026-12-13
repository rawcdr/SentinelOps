"""Dataset inventory builder inspecting collected peripherals without modifying or duplicating raw files."""

from __future__ import annotations

from pathlib import Path

from app.data.registry.dataset_registry import DatasetRegistry
from app.evaluation.schemas import DatasetInventoryEntry

_KNOWN_LIMITATIONS: dict[str, dict[str, object]] = {
    "loghub_hdfs": {
        "missing_modalities": ["metrics", "traces"],
        "gt": ["anomaly_label"],
        "ts": "timestamp",
        "svc": "component (service unknown; not fabricated)",
        "split": "60/20/20 grouped by block_id (seeded=42, loghub_log_detection_v1.json)",
        "limits": (
            "Single-host/component HDFS archive; timestamps encoded as YYMMDD HHMMSS; metrics/traces unavailable."
        ),
        "supported": True,
    },
    "loghub_bgl": {
        "missing_modalities": ["metrics", "traces"],
        "gt": ["anomaly_label"],
        "ts": "timestamp",
        "svc": "component",
        "split": "Chronological bounded slice & seeded split (loghub_log_detection_v1.json)",
        "limits": "Supercomputer RAS node logs; alert tag '-' vs defect label; no distributed traces.",
        "supported": True,
    },
    "loghub_openstack": {
        "missing_modalities": ["metrics", "traces"],
        "gt": ["anomaly_label (by filename: normal1/2 vs abnormal)"],
        "ts": "timestamp",
        "svc": "component",
        "split": "Matched bounded slice from normal1 + abnormal files (loghub_log_detection_v1.json)",
        "limits": "Labels inferred from upstream file boundaries; requires separate normal & abnormal sampling.",
        "supported": True,
    },
    "aiops_challenge_2020": {
        "missing_modalities": ["logs"],
        "gt": ["fault_injection_time", "ground_truth_root_cause"],
        "ts": "timestamp",
        "svc": "service_name",
        "split": "Bounded streaming case sample (non-commercial license)",
        "limits": "Logs unavailable in downloaded metric/trace ZIP; non-commercial research/teaching license.",
        "supported": True,
    },
    "rcaeval_re2": {
        "missing_modalities": ["traces (in re2ss Sock Shop subset)"],
        "gt": ["fault_injection_time", "ground_truth_root_cause", "fault_type"],
        "ts": "timestamp",
        "svc": "service_name",
        "split": "60/20/20 grouped by case_id (162 train / 54 val / 54 test, seed=42)",
        "limits": "re2ss subset lacks trace spans; metrics & logs aligned by case_id injection window.",
        "supported": True,
    },
    "aiopsarena": {
        "missing_modalities": [],
        "gt": ["fault_type", "affected_services", "ground_truth_root_cause"],
        "ts": "timestamp",
        "svc": "service_name",
        "split": "Bounded scenario evaluation across single/complex fault scenarios",
        "limits": "Small scenario count (~780 MB subset); suitable for exploratory multimodal validation.",
        "supported": True,
    },
    "google_cluster_trace": {
        "missing_modalities": ["raw_cluster_trace_tables (BigQuery only, 2.4 TiB)"],
        "gt": [],
        "ts": "NOT_APPLICABLE",
        "svc": "NOT_APPLICABLE",
        "split": "NOT_APPLICABLE (schema/docs/notebooks only)",
        "limits": "Only documentation/protobuf/notebooks exist locally; excluded from empirical detection claims.",
        "supported": False,
    },
    "opentelemetry_demo": {
        "missing_modalities": ["static_historical_labels"],
        "gt": [],
        "ts": "runtime_otel_span",
        "svc": "service.name",
        "split": "NOT_APPLICABLE (live simulator / repo source only)",
        "limits": (
            "Full 20-service Docker stack exceeds comfortable laptop headroom (~6 GB RAM); "
            "lightweight FastAPI simulator used."
        ),
        "supported": False,
    },
}


def inspect_dataset_inventory(peripherals_dir: Path) -> list[DatasetInventoryEntry]:
    """Inspect all registered adapters and summarize modalities, splits, and limitations."""
    registry = DatasetRegistry(peripherals_dir)
    entries: list[DatasetInventoryEntry] = []
    for meta in registry.list_metadata(refresh=False):
        info = _KNOWN_LIMITATIONS.get(meta.dataset_id, {})
        missing_raw = info.get("missing_modalities", [])
        gt_raw = info.get("gt", [])
        entries.append(
            DatasetInventoryEntry(
                dataset_id=meta.dataset_id,
                dataset_name=meta.dataset_name,
                dataset_version=meta.dataset_version,
                category="historical_benchmark" if info.get("supported", False) else "unit",
                modalities=list(meta.modalities),
                missing_modalities=list(missing_raw) if isinstance(missing_raw, list) else [],
                file_count=int(meta.file_count),
                size_mb=round(meta.size_bytes / (1024 * 1024), 2),
                sample_records_inspected=int(meta.record_count or 0),
                ground_truth_fields=list(gt_raw) if isinstance(gt_raw, list) else [],
                timestamp_field=str(info.get("ts", "timestamp")),
                service_field=str(info.get("svc", "service_name")),
                split_strategy=str(info.get("split", "seeded_grouped_42")),
                license_note=meta.license,
                data_quality_limitations=str(info.get("limits", "")),
                benchmark_supported=bool(info.get("supported", False)),
            )
        )
    return entries
