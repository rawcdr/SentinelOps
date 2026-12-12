# SentinelOps Data Flow (Phase 01)

## Source-to-Normalized Data Flow

```mermaid
flowchart LR
    RAW[peripherals/ Immutable Raw Datasets<br/>ZIP, TAR.GZ, Parquet, CSV, Proto, Compose] --> STREAM[Streaming Readers<br/>zipfile / tarfile / PyArrow iter_batches]
    STREAM --> NORM[Canonical Normalizers<br/>UTC Timestamps, Raw Preservation, Lineages]
    NORM --> DQ[DataQualityTracker<br/>Duplicates, Missing Fields, Anomalies]
    DQ -->|Valid Canonical Models| OUT[data/processed/<br/>Streaming Parquet & JSONL]
    DQ -->|Quality Report| REP[ValidationReport JSON / API]
    OUT --> BM[BenchmarkManifest Generator<br/>data/benchmarks/ seed=42]
```

## Storage Separation
- `peripherals/`: Untouched raw source datasets (~9.55 GiB total across 8 sources).
- `data/raw/source_manifest.json`: Reference inventory pointing to `peripherals/` without duplicating blobs.
- `data/schemas/`: Exported JSON Schemas for all 5 canonical Pydantic v2 contracts.
- `data/processed/`: Normalized sample outputs partitioned by modality (`logs/`, `metrics/`, `traces/`, `incidents/`, `metadata/`).
- `data/benchmarks/`: Leakage-free split manifests (`detection/`, `rca/`, `multimodal/`).
