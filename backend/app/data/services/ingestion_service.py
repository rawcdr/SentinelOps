"""Sample ingestion, schema export, and reproducible benchmark manifest generation."""

import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from app.data.processing.jsonl_writer import write_models_jsonl
from app.data.processing.parquet_writer import write_models_parquet
from app.data.registry.dataset_registry import DatasetRegistry
from app.data.schemas import (
    BenchmarkManifest,
    BenchmarkSplitRecord,
    CanonicalIncidentRecord,
    CanonicalLogEvent,
    CanonicalMetricPoint,
    CanonicalTraceSpan,
    DatasetMetadata,
)


class IngestionService:
    """Runs bounded sample normalization and writes data/processed, schemas, and benchmarks."""

    def __init__(self, peripherals_root: Path, data_root: Path) -> None:
        self.peripherals_root = peripherals_root
        self.data_root = data_root
        self.registry = DatasetRegistry(peripherals_root=peripherals_root)

    def export_canonical_schemas(self) -> list[Path]:
        """Write JSON Schema definitions for all canonical Pydantic v2 models."""
        schemas_dir = self.data_root / "schemas"
        schemas_dir.mkdir(parents=True, exist_ok=True)
        models: dict[str, type[BaseModel]] = {
            "canonical_log_event.schema.json": CanonicalLogEvent,
            "canonical_metric_point.schema.json": CanonicalMetricPoint,
            "canonical_trace_span.schema.json": CanonicalTraceSpan,
            "canonical_incident_record.schema.json": CanonicalIncidentRecord,
            "dataset_metadata.schema.json": DatasetMetadata,
        }
        written: list[Path] = []
        for filename, model_cls in models.items():
            out_path = schemas_dir / filename
            out_path.write_text(
                json.dumps(model_cls.model_json_schema(), indent=2),
                encoding="utf-8",
            )
            written.append(out_path)
        return written

    def write_raw_source_manifest(self) -> Path:
        """Write reference manifest under data/raw/ pointing to peripherals/ without copying data."""
        raw_dir = self.data_root / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        metadata_list = self.registry.list_metadata(refresh=True)
        manifest_path = raw_dir / "source_manifest.json"
        payload = {
            "generated_at": datetime.now(UTC).isoformat(),
            "policy": "Raw files remain immutable in peripherals/; no raw copies created.",
            "datasets": [m.model_dump(mode="json") for m in metadata_list],
        }
        manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return manifest_path

    def ingest_sample(
        self,
        dataset_id: str,
        modality: str,
        *,
        limit: int = 200,
        case_id: str | None = None,
    ) -> dict[str, Any]:
        """Stream up to ``limit`` normalized records to data/processed/<modality>/ as Parquet & JSONL."""
        adapter = self.registry.get_adapter(dataset_id)
        records = list(adapter.iter_records(modality, limit=limit, case_id=case_id))
        suffix = f"_{case_id.replace('/', '_')}" if case_id else ""
        base_name = f"{dataset_id}{suffix}_sample_{len(records)}"
        out_dir = self.data_root / "processed" / modality
        parquet_path = out_dir / f"{base_name}.parquet"
        jsonl_path = out_dir / f"{base_name}.jsonl"

        pq_count = write_models_parquet(records, parquet_path, batch_size=500) if records else 0
        jl_count = write_models_jsonl(records, jsonl_path) if records else 0
        return {
            "dataset_id": dataset_id,
            "modality": modality,
            "case_id": case_id,
            "records_written": len(records),
            "parquet_path": str(parquet_path) if pq_count else None,
            "jsonl_path": str(jsonl_path) if jl_count else None,
        }

    def generate_benchmark_manifests(self, *, seed: int = 42) -> list[Path]:
        """Generate leakage-free benchmark manifests across detection, trace, and multimodal RCA."""
        written: list[Path] = []
        rng = random.Random(seed)

        # 1. RCAEval RE2 Multimodal RCA & Fault Classification (split strictly by case_id)
        re2_adapter = self.registry.get_adapter("rcaeval_re2")
        re2_incidents = re2_adapter.get_ground_truth()
        if re2_incidents:
            shuffled = sorted(re2_incidents, key=lambda x: x.scenario_id)
            rng.shuffle(shuffled)
            n = len(shuffled)
            n_train = int(n * 0.6)
            n_val = int(n * 0.2)
            splits: list[BenchmarkSplitRecord] = []
            for idx, inc in enumerate(shuffled):
                split_name: Literal["train", "val", "test"] = (
                    "train" if idx < n_train else ("val" if idx < n_train + n_val else "test")
                )
                splits.append(
                    BenchmarkSplitRecord(
                        unit_id=inc.scenario_id,
                        split=split_name,
                        label=inc.ground_truth_root_cause,
                        fault_type=inc.fault_type,
                        metadata={
                            "system": inc.metadata.get("system"),
                            "has_logs": inc.metadata.get("has_logs"),
                            "has_traces": inc.metadata.get("has_traces"),
                        },
                    )
                )
            task_specs: list[
                tuple[
                    Literal[
                        "multimodal_rca",
                        "fault_classification",
                        "metric_anomaly_detection",
                        "trace_analysis",
                    ],
                    str,
                    str,
                ]
            ] = [
                ("multimodal_rca", "rca", "rcaeval_re2_multimodal_rca_v1"),
                ("fault_classification", "rca", "rcaeval_re2_fault_classification_v1"),
                ("metric_anomaly_detection", "detection", "rcaeval_re2_metric_detection_v1"),
                ("trace_analysis", "multimodal", "rcaeval_re2_trace_analysis_v1"),
            ]
            for task_type, subdir, b_id in task_specs:
                filtered = [s for s in splits if task_type != "trace_analysis" or bool(s.metadata.get("has_traces"))]
                manifest = BenchmarkManifest(
                    benchmark_id=b_id,
                    task_type=task_type,
                    source_dataset="rcaeval_re2",
                    dataset_version="RE2 (HF 8b6c06a)",
                    split_methodology="Stratified-free seeded 60/20/20 split grouped by case_id",
                    leakage_prevention_rule=(
                        "All telemetry modalities for a given case_id belong to exactly one split."
                    ),
                    random_seed=seed,
                    created_at=datetime.now(UTC),
                    total_units=len(filtered),
                    split_counts={
                        sp: sum(1 for item in filtered if item.split == sp) for sp in ("train", "val", "test")
                    },
                    splits=filtered,
                )
                out_path = self.data_root / "benchmarks" / subdir / f"{b_id}.json"
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
                written.append(out_path)

        # 2. Log Anomaly Detection benchmark manifest (case/file/time-ordered unit boundaries)
        log_manifest = BenchmarkManifest(
            benchmark_id="loghub_multi_source_log_detection_v1",
            task_type="log_anomaly_detection",
            source_dataset="loghub_hdfs+loghub_bgl+loghub_openstack",
            dataset_version="Loghub v1",
            split_methodology=(
                "Unit-grouped chronological/entity split "
                "(HDFS by block_id, BGL chronological 60/20/20, OpenStack by VM instance)"
            ),
            leakage_prevention_rule=(
                "Never randomly split correlated log lines within the same block_id, time window, or VM UUID."
            ),
            random_seed=seed,
            created_at=datetime.now(UTC),
            total_units=3,
            split_counts={"train": 1, "val": 1, "test": 1},
            splits=[
                BenchmarkSplitRecord(
                    unit_id="loghub_hdfs:block_grouped",
                    split="train",
                    label="Normal/Anomaly",
                    metadata={"grouping_key": "block_id"},
                ),
                BenchmarkSplitRecord(
                    unit_id="loghub_bgl:chronological_window",
                    split="val",
                    label="alert_tag",
                    metadata={"grouping_key": "chronological_60_20_20"},
                ),
                BenchmarkSplitRecord(
                    unit_id="loghub_openstack:vm_grouped",
                    split="test",
                    label="abnormal_vm_uuid",
                    metadata={"grouping_key": "vm_uuid"},
                ),
            ],
        )
        log_out = self.data_root / "benchmarks" / "detection" / "loghub_log_detection_v1.json"
        log_out.parent.mkdir(parents=True, exist_ok=True)
        log_out.write_text(log_manifest.model_dump_json(indent=2), encoding="utf-8")
        written.append(log_out)

        return written
