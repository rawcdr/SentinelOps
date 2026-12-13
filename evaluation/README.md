# SentinelOps Evaluation & Benchmark Workspace

Reproducible evaluation entrypoints, dataset compatibility matrices, and exported benchmark summaries for SentinelOps.

## Directory Layout

- `run_evaluation.py` — Unified CLI launcher delegating to `backend/app/evaluation/cli.py` and `backend/app/evaluation/detection_generalization_benchmark.py`.
- `suites_manifest.json` — Registered evaluation suites, categories, and dataset compatibility rules.
- `datasets/dataset_compatibility.csv` — Empirically audited schema, granularity, timezone, and evaluation unit compatibility across all 7 historical datasets.
- `benchmarks/per_dataset_results.csv` — Before/after summary per dataset (`HDFS`, `OpenStack`, `BGL`, `RCAEval RE2`, `AIOps Challenge 2020`, `AIOpsArena`, `Google Cluster Trace`).
- `benchmarks/per_detector_results.csv` — Full classification, latency, throughput, memory, and bootstrap confidence intervals across all evaluated detectors.

## Quick Commands

```powershell
# List all end-to-end platform evaluation suites
python evaluation/run_evaluation.py --mode suites --list

# Run full platform evaluation (deterministic detection, correlation, remediation safety, recovery, E2E)
python evaluation/run_evaluation.py --mode suites --suite full --no-live-llm

# Run grouped historical detection generalization benchmark across collected peripherals/ datasets
python evaluation/run_evaluation.py --mode detection-generalization
```
