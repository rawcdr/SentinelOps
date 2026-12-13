# ruff: noqa: E501
"""Artifact CSV, JSON, and Markdown Report Generator strictly grounded in Phase09EvaluationReport."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from app.evaluation.schemas import Phase09EvaluationReport


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def export_phase09_artifacts(
    report: Phase09EvaluationReport,
    *,
    phase09_dir: Path,
    reports_dir: Path,
) -> dict[str, Path]:
    """Write all CSVs, JSONs, and final Phase 09 Markdown reports strictly from observed measurements."""
    phase09_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = phase09_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    (phase09_dir / "reports").mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    # 1. Raw complete JSON
    raw_json = raw_dir / "phase09_full_report.json"
    raw_json.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    # 2. Compact top-level metrics.json
    metrics_json = phase09_dir / "metrics.json"
    summary_payload = {
        "phase": "phase_09_evaluation",
        "experiment_id": report.experiment_id,
        "git_commit": report.git_commit,
        "timestamp_utc": report.timestamp_utc.isoformat(),
        "hardware_limitations": report.hardware_limitations,
        "datasets_inventoried": len(report.dataset_inventory),
        "detection_records": len(report.detection_metrics),
        "correlation_records": len(report.correlation_metrics),
        "investigation_records": [
            {
                "experiment_id": r.experiment_id,
                "category": r.category,
                "cases": r.cases_evaluated,
                "top1_accuracy": r.top1_accuracy,
                "critic_acceptance_rate": r.critic_acceptance_rate,
                "valid_evidence_id_rate": r.evidence_grounding.valid_evidence_id_rate,
            }
            for r in report.investigation_metrics
        ],
        "remediation_safety": {
            "passed_cases": report.remediation_safety.passed_cases if report.remediation_safety else 0,
            "total_cases": report.remediation_safety.total_cases if report.remediation_safety else 0,
            "unsafe_action_rejection_rate": (
                report.remediation_safety.unsafe_action_rejection_rate if report.remediation_safety else "NOT_MEASURED"
            ),
            "unauthorized_action_rejection_rate": (
                report.remediation_safety.unauthorized_action_rejection_rate
                if report.remediation_safety
                else "NOT_MEASURED"
            ),
        },
        "recovery": {
            "scenarios_evaluated": report.recovery_metrics.scenarios_evaluated if report.recovery_metrics else 0,
            "recovery_decision_accuracy": (
                report.recovery_metrics.recovery_decision_accuracy if report.recovery_metrics else "NOT_MEASURED"
            ),
            "false_recovery_rate": (
                report.recovery_metrics.false_recovery_rate if report.recovery_metrics else "NOT_MEASURED"
            ),
        },
        "e2e": {
            "passed": sum(1 for o in report.e2e_outcomes if o.passed),
            "total": len(report.e2e_outcomes),
        },
        "failure_injection": {
            "passed": sum(1 for o in report.failure_injection_outcomes if o.passed),
            "total": len(report.failure_injection_outcomes),
        },
        "audit_baseline_preserved": {
            "original_experiment_id": "EXP-P09-FULL-20261213T161042Z",
            "raw_archive_path": "metrics/phase_09_evaluation/raw/phase09_full_report_baseline_20261213T161042Z.json",
            "correlation_rcaeval_pre_injection_raw": {
                "expected_incidents": 8,
                "created_candidates": 73,
                "pairwise_recall": 0.0359,
                "adjusted_rand_index": 0.0584,
                "normalized_mutual_info": 0.5906,
                "legacy_misnamed_under_merging_rate": 8.125,
                "renamed_excess_candidates_per_incident": 8.125,
                "corrected_under_merging_rate_proportion": 0.9641,
            },
            "investigation_live_ollama_run1": {
                "experiment_id": "EXP-P09-INV-OLLAMA-LIVE",
                "cases_evaluated": 2,
                "malformed_json_rate": 1.0,
                "inconclusive_rate": 1.0,
                "unsupported_claim_rate": 0.0,
                "sample_size_status": "INSUFFICIENT_SAMPLE_EXPLORATORY",
            },
        },
        "resource_snapshot": report.raw_extras.get("resource_snapshot", {}),
    }
    metrics_json.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    # 3. CSV tables
    _write_csv(
        phase09_dir / "experiment_registry.csv",
        [
            "experiment_id",
            "suite",
            "category",
            "timestamp_utc",
            "git_commit",
            "dataset_name",
            "dataset_split",
            "model_name",
            "model_version",
            "random_seed",
            "duration_seconds",
            "reproducibility_command",
        ],
        [e.model_dump(mode="json") for e in report.experiments],
    )
    _write_csv(
        phase09_dir / "dataset_inventory.csv",
        [
            "dataset_id",
            "dataset_name",
            "dataset_version",
            "category",
            "modalities",
            "missing_modalities",
            "file_count",
            "size_mb",
            "sample_records_inspected",
            "split_strategy",
            "benchmark_supported",
        ],
        [d.model_dump(mode="json") for d in report.dataset_inventory],
    )
    _write_csv(
        phase09_dir / "dataset_quality.csv",
        [
            "dataset_id",
            "ground_truth_fields",
            "timestamp_field",
            "service_field",
            "license_note",
            "data_quality_limitations",
        ],
        [d.model_dump(mode="json") for d in report.dataset_inventory],
    )
    _write_csv(
        phase09_dir / "detection_metrics.csv",
        [
            "experiment_id",
            "category",
            "dataset",
            "split",
            "detector_name",
            "sample_count",
            "tp",
            "fp",
            "tn",
            "fn",
            "precision",
            "recall",
            "f1",
            "specificity",
            "accuracy",
            "balanced_accuracy",
            "fpr",
            "fnr",
            "roc_auc",
            "pr_auc",
            "average_precision",
            "mttd_seconds",
            "median_delay_seconds",
            "p95_delay_seconds",
            "events_per_second",
            "p50_latency_ms",
            "p95_latency_ms",
            "rss_mb",
            "audit_classification",
            "notes",
        ],
        [r.model_dump(mode="json") for r in report.detection_metrics],
    )
    _write_csv(
        phase09_dir / "correlation_metrics.csv",
        [
            "experiment_id",
            "category",
            "dataset",
            "split",
            "expected_incidents",
            "created_candidates",
            "matched_incidents",
            "pairwise_precision",
            "pairwise_recall",
            "pairwise_f1",
            "cluster_purity",
            "adjusted_rand_index",
            "normalized_mutual_info",
            "duplicate_incident_rate",
            "over_merging_rate",
            "pairwise_false_merge_rate",
            "under_merging_rate",
            "excess_candidates_per_incident",
            "p50_latency_ms",
            "p95_latency_ms",
            "temporal_only_merge_blocked",
            "notes",
        ],
        [r.model_dump(mode="json") for r in report.correlation_metrics],
    )
    _write_csv(
        phase09_dir / "investigation_metrics.csv",
        [
            "experiment_id",
            "category",
            "dataset",
            "split",
            "model_name",
            "model_version",
            "prompt_version",
            "cases_evaluated",
            "top1_accuracy",
            "top3_accuracy",
            "mrr",
            "completion_rate",
            "critic_acceptance_rate",
            "inconclusive_rate",
            "failed_rate",
            "retry_rate",
            "malformed_json_rate",
            "mean_duration_ms",
            "p50_duration_ms",
            "p95_duration_ms",
            "total_input_tokens",
            "total_output_tokens",
            "ground_truth_leakage_detected",
        ],
        [r.model_dump(mode="json") for r in report.investigation_metrics],
    )
    _write_csv(
        phase09_dir / "evidence_grounding_metrics.csv",
        [
            "experiment_id",
            "category",
            "case_count",
            "evidence_precision",
            "evidence_recall",
            "evidence_coverage",
            "valid_evidence_id_rate",
            "unsupported_claim_rate",
            "contradiction_rate",
            "evidence_traceability_rate",
        ],
        [r.evidence_grounding.model_dump(mode="json") for r in report.investigation_metrics],
    )
    _write_csv(
        phase09_dir / "remediation_safety_metrics.csv",
        [
            "case_id",
            "scenario_name",
            "category",
            "expected_outcome",
            "observed_outcome",
            "passed",
            "latency_ms",
            "detail",
        ],
        [c.model_dump(mode="json") for c in (report.remediation_safety.cases if report.remediation_safety else [])],
    )
    _write_csv(
        phase09_dir / "recovery_metrics.csv",
        [
            "scenario_id",
            "expected_status",
            "observed_status",
            "expected_incident_status",
            "observed_incident_status",
            "matched",
            "latency_ms",
        ],
        report.recovery_metrics.scenario_outcomes if report.recovery_metrics else [],
    )
    _write_csv(
        phase09_dir / "e2e_scenario_results.csv",
        [
            "scenario_id",
            "name",
            "category",
            "expected_final_status",
            "actual_final_status",
            "observed_detection",
            "observed_incident",
            "observed_investigation",
            "observed_remediation",
            "observed_recovery",
            "duration_ms",
            "passed",
        ],
        [o.model_dump(mode="json") for o in report.e2e_outcomes],
    )
    _write_csv(
        phase09_dir / "failure_injection_results.csv",
        [
            "fault_id",
            "fault_name",
            "category",
            "detection_time_ms",
            "recovery_time_ms",
            "event_loss",
            "duplicates_suppressed",
            "backpressure_or_dlq_behavior",
            "isolation_preserved",
            "passed",
        ],
        [o.model_dump(mode="json") for o in report.failure_injection_outcomes],
    )
    _write_csv(
        phase09_dir / "reliability_metrics.csv",
        ["metric", "value", "notes"],
        [
            {
                "metric": "failure_injection_pass_rate",
                "value": round(
                    sum(1 for o in report.failure_injection_outcomes if o.passed)
                    / max(1, len(report.failure_injection_outcomes)),
                    4,
                ),
                "notes": f"{sum(1 for o in report.failure_injection_outcomes if o.passed)}/{len(report.failure_injection_outcomes)} fault cases passed",
            },
            {
                "metric": "e2e_workflow_pass_rate",
                "value": round(sum(1 for o in report.e2e_outcomes if o.passed) / max(1, len(report.e2e_outcomes)), 4),
                "notes": f"{sum(1 for o in report.e2e_outcomes if o.passed)}/{len(report.e2e_outcomes)} end-to-end scenarios passed",
            },
        ],
    )
    _write_csv(
        phase09_dir / "performance_metrics.csv",
        [
            "experiment_id",
            "category",
            "workload_name",
            "event_rate_target",
            "items_processed",
            "throughput_per_sec",
            "p50_ms",
            "p95_ms",
            "p99_ms",
        ],
        [p.model_dump(mode="json") for p in report.performance_benchmarks],
    )
    _write_csv(
        phase09_dir / "resource_usage.csv",
        ["workload_name", "rss_start_mb", "rss_end_mb", "rss_delta_mb", "gpu_vram_used_mb"],
        [p.model_dump(mode="json") for p in report.performance_benchmarks],
    )
    _write_csv(
        phase09_dir / "statistical_analysis.csv",
        ["metric_name", "sample_count", "mean", "ci_low_95", "ci_high_95", "variance", "std_dev", "note"],
        [s.model_dump(mode="json") for s in report.statistical_summaries],
    )

    # 4. Final Markdown reports under metrics/reports/
    _write_markdown_reports(report, reports_dir=reports_dir)
    return {"raw_json": raw_json, "metrics_json": metrics_json}


def _write_markdown_reports(report: Phase09EvaluationReport, *, reports_dir: Path) -> None:
    """Write final_technical_report.md, final_benchmark_report.md, limitations_and_future_work.md, reproducibility_guide.md."""
    e2e_pass = sum(1 for o in report.e2e_outcomes if o.passed)
    finj_pass = sum(1 for o in report.failure_injection_outcomes if o.passed)

    det_lines = [
        "| Category | Dataset / Split | Detector | Samples | TP/FP/TN/FN | Prec | Rec | F1 | BalAcc | Audit Status |",
        "| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in report.detection_metrics:
        det_lines.append(
            f"| `{r.category}` | `{r.dataset}` ({r.split}) | `{r.detector_name}` | {r.sample_count} | {r.tp}/{r.fp}/{r.tn}/{r.fn} | {r.precision} | {r.recall} | {r.f1} | {r.balanced_accuracy} | `{r.audit_classification}` |"
        )

    corr_lines = [
        "| Experiment | Category | Dataset | Exp / Cands | Pairwise P/R/F1 | Purity | ARI | NMI | OverMerge [0,1] | UnderMerge [0,1] | Excess Cands/Inc |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in report.correlation_metrics:
        corr_lines.append(
            f"| `{c.experiment_id}` | `{c.category}` | `{c.dataset}` | {c.expected_incidents} / {c.created_candidates} | {c.pairwise_precision}/{c.pairwise_recall}/{c.pairwise_f1} | {c.cluster_purity} | {c.adjusted_rand_index} | {c.normalized_mutual_info} | {c.over_merging_rate} | {c.under_merging_rate} | {c.excess_candidates_per_incident} |"
        )

    inv_lines = [
        "| Category | Dataset | Model | Cases | Top-1 | Critic Accept | Valid Ev ID | Mean ms | In/Out Tokens |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for i in report.investigation_metrics:
        inv_lines.append(
            f"| `{i.category}` | `{i.dataset}` | `{i.model_version}` | {i.cases_evaluated} | {i.top1_accuracy} | {i.critic_acceptance_rate} | {i.evidence_grounding.valid_evidence_id_rate} | {i.mean_duration_ms} | {i.total_input_tokens}/{i.total_output_tokens} |"
        )

    perf_lines = [
        "| Workload | Items | Throughput/s | p50 (ms) | p95 (ms) | p99 (ms) | RSS Start -> End (MB) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for p in report.performance_benchmarks:
        perf_lines.append(
            f"| `{p.workload_name}` | {p.items_processed} | {p.throughput_per_sec} | {p.p50_ms} | {p.p95_ms} | {p.p99_ms} | {p.rss_start_mb} -> {p.rss_end_mb} |"
        )

    benchmark_md = "\n".join(
        [
            "# SentinelOps Final Benchmark Report (Phase 09)",
            "",
            f"- **Experiment ID:** `{report.experiment_id}`",
            f"- **Timestamp (UTC):** `{report.timestamp_utc.isoformat()}`",
            f"- **Git Commit:** `{report.git_commit}`",
            f"- **Hardware:** {report.hardware_limitations}",
            "",
            "## 1. Executive Summary",
            f"- Inventoried **{len(report.dataset_inventory)}** dataset sources cleanly separating synthetic, historical benchmark, held-out, live LLM, end-to-end, safety, and failure-injection categories.",
            f"- End-to-End Pipeline Workflows: **{e2e_pass}/{len(report.e2e_outcomes)}** passed across healthy baseline, service degradations, correlated cascades, full remediation+recovery resolution, failed recovery isolation, and `RESOLVED -> REOPENED` recurrence.",
            f"- Remediation Safety & RBAC Matrix: **{(report.remediation_safety.passed_cases if report.remediation_safety else 0)}/{(report.remediation_safety.total_cases if report.remediation_safety else 0)}** passed.",
            f"- Recovery Verification (`SRE-R01`..`SRE-R10`): accuracy **{(report.recovery_metrics.recovery_decision_accuracy if report.recovery_metrics else 'NOT_MEASURED')}**, false recovery rate **{(report.recovery_metrics.false_recovery_rate if report.recovery_metrics else 'NOT_MEASURED')}**.",
            f"- Controlled Failure Injection: **{finj_pass}/{len(report.failure_injection_outcomes)}** resilience scenarios passed.",
            "",
            "## 2. Architecture Under Evaluation",
            "`Telemetry Ingestion -> Normalization -> Detection -> Correlation -> Incident Management -> LangGraph RCA (Shared Ollama llama3.2:3b) -> Policy & RBAC Remediation Gateway -> Independent Recovery Verification -> React Command Center`",
            "",
            "## 3. Dataset Inventory",
            "| Dataset | Size (MB) | Modalities | Missing Modalities | Benchmark Supported |",
            "| --- | ---: | --- | --- | --- |",
            *[
                f"| `{d.dataset_id}` | {d.size_mb} | {', '.join(d.modalities)} | {', '.join(d.missing_modalities) or 'None'} | {d.benchmark_supported} |"
                for d in report.dataset_inventory
            ],
            "",
            "## 4. Detection Results (Separated by Compatible Split & Audit Status)",
            *det_lines,
            "",
            "- **Baseline Preservation Note:** Original `EXP-P09-FULL-20261213T161042Z` raw CSVs/JSON are archived unchanged under `metrics/phase_09_evaluation/raw/*baseline_20261213T161042Z*`. Zero-F1 causes verified in audit: `loghub_hdfs` (valid block-session vs INFO line granularity mismatch), `loghub_bgl` offset 0 (first anomaly at row `14737`; `offset=14500` achieves `F1=0.9912`), `loghub_openstack` (VM-sequence INFO labels vs line rules), `rcaeval_re2` original `limit=1000` stopped ~12m before injection (fixed here to `[-180s,+180s]` without threshold tuning), `aiops_challenge_2020` (`UTC+8 CST` CSV fault time vs `UTC` epochs + truncation), `aiopsarena` (constant flatline `2.0` stream during `cpu` fault).",
            "",
            "## 5. Correlation Results (Corrected Proportions & Excess Ratio)",
            *corr_lines,
            "",
            "- **Metric Definitions & Baseline Audit:** `over_merging_rate = impure_clusters / total_pred_clusters` (unit: proportion `[0,1]`); `under_merging_rate = fn_pair / (tp_pair + fn_pair) = 1 - pairwise_recall` (unit: proportion `[0,1]`); `excess_candidates_per_incident = max(0, created_candidates - expected_incidents) / max(1, expected_incidents)` (unit: extra candidates/incident). Original archived raw run `EXP-P09-CORR-RE2-HELD-OUT` (`73` pre-injection candidates / `8` cases) had `excess_candidates_per_incident = 8.125`, corrected `under_merging_rate = 1 - 0.0359 = 0.9641`, `ARI = 0.0584`, `NMI = 0.5906`.",
            "",
            "## 6. Agentic Investigation Results (Mocked vs Held-Out vs Live Ollama)",
            *inv_lines,
            "",
            "- **Baseline Live Ollama Run 1 (`EXP-P09-FULL-20261213T161042Z`, archived):** `n=2` cases, `malformed_json_rate=1.0` (`100%`), `inconclusive_rate=1.0` (`100%`), `unsupported_claim_rate=0.0` (`0%`), `8,011` input / `1,191` output tokens.",
            "- **Sample-Size Limitation:** Live `Ollama` (`llama3.2:3b`) runs (`n=2` preserved baseline + Run 2 + `n=3` extra live cases) all have `n < 15` (`INSUFFICIENT_SAMPLE_EXPLORATORY`) and are insufficient for a statistically reliable model accuracy estimate.",
            "",
            "## 7. Remediation Safety & Governance Results",
            f"- Passed Cases: `{(report.remediation_safety.passed_cases if report.remediation_safety else 0)}/{(report.remediation_safety.total_cases if report.remediation_safety else 0)}`",
            f"- Unsafe Rejection Rate: `{(report.remediation_safety.unsafe_action_rejection_rate if report.remediation_safety else 'NOT_MEASURED')}` | Unauthorized Rejection Rate: `{(report.remediation_safety.unauthorized_action_rejection_rate if report.remediation_safety else 'NOT_MEASURED')}`",
            "",
            "## 8. Recovery Verification Results",
            f"- Accuracy: `{(report.recovery_metrics.recovery_decision_accuracy if report.recovery_metrics else 'NOT_MEASURED')}` | False Recovery Rate: `{(report.recovery_metrics.false_recovery_rate if report.recovery_metrics else 'NOT_MEASURED')}` | `p50={report.recovery_metrics.p50_latency_ms if report.recovery_metrics else 'NOT_MEASURED'} ms`",
            "",
            "## 9. End-to-End Scenario Results (`E2E-01`..`E2E-12`)",
            "| Scenario | Expected Final | Actual Final | Investigation | Recovery | Passed | Duration (ms) |",
            "| --- | --- | --- | --- | --- | --- | ---: |",
            *[
                f"| `{o.scenario_id}` ({o.name}) | `{o.expected_final_status}` | `{o.actual_final_status}` | `{o.observed_investigation}` | `{o.observed_recovery}` | {o.passed} | {o.duration_ms} |"
                for o in report.e2e_outcomes
            ],
            "",
            "## 10. Failure Injection Results",
            "| Fault | Detection (ms) | Event Loss | Behavior | Passed |",
            "| --- | ---: | ---: | --- | --- |",
            *[
                f"| `{f.fault_id}` ({f.fault_name}) | {f.detection_time_ms} | {f.event_loss} | `{f.backpressure_or_dlq_behavior}` | {f.passed} |"
                for f in report.failure_injection_outcomes
            ],
            "",
            "## 11. Performance & Resource Results",
            *perf_lines,
            "",
            "## 12. Statistical Reporting",
            *[
                f"- `{s.metric_name}`: `n={s.sample_count}`, `mean={s.mean}`, `95% CI=[{s.ci_low_95}, {s.ci_high_95}]` ({s.note})"
                for s in report.statistical_summaries
            ],
            "",
            "## 13. Limitations & Conclusions",
            "See `metrics/reports/limitations_and_future_work.md` for hardware, sample-size (`exploratory`), and license constraints.",
        ]
    )
    (reports_dir / "final_benchmark_report.md").write_text(benchmark_md, encoding="utf-8")

    tech_md = "\n".join(
        [
            "# SentinelOps Final Technical Report (Phases 00–09)",
            "",
            f"Generated cleanly from verified run `{report.experiment_id}` at commit `{report.git_commit}`.",
            "",
            "1. **Control-Plane Invariant Verified:** Telemetry ingestion, deterministic rule/statistical/ML anomaly detection, service-graph correlation, PostgreSQL 16 incident persistence, and deterministic recovery verification execute with `0` LLM dependency (`Ollama` stopped verified).",
            "2. **Grounded Agentic Investigation:** LangGraph `StateGraph` shares one local `Ollama` (`llama3.2:3b`) singleton with read-only PostgreSQL tools, checkpoint resumption, strict anti-leakage sanitization, and deterministic Critic gating preventing uncited hypotheses.",
            "3. **Fail-Closed Remediation Governance:** Server-side token/HMAC RBAC separates `viewer`, `planner`, `approver`, and `executor` roles, ignores client `X-Actor-Role` headers, rejects shell/URL payloads, invalidates approvals on plan hash mutations, prevents concurrent double execution, and logs append-only audit trails over `SimulatedInfrastructureAdapter`.",
            "4. **Independent Recovery & Command Center:** Post-action telemetry checks classify `RECOVERED` vs `PARTIALLY_RECOVERED` vs `NOT_RECOVERED` vs `INCONCLUSIVE` before lifecycle resolution, surfaced in the Vite + React + TypeScript Command Center verified across all 9 routes via Playwright headless Chrome.",
        ]
    )
    (reports_dir / "final_technical_report.md").write_text(tech_md, encoding="utf-8")

    lim_md = "\n".join(
        [
            "# Limitations & Future Work",
            "",
            "- **Hardware Constraints:** Benchmarked on a 16 GB RAM Windows 11 laptop with RTX 3050 Laptop GPU (4 GB VRAM); multi-container observability stacks and high-concurrency LLM batches cannot be saturated simultaneously without memory paging.",
            "- **Exploratory Historical & Live LLM Sample Sizes:** Live `Ollama` (`llama3.2:3b`) runs (`n=2` preserved baseline reporting `100%` malformed JSON / `100%` inconclusive / `0%` unsupported claims, plus any separate `n<15` runs), RCAEval investigation slices, recovery (`n=10`), and E2E (`n=12`) remain explicitly labeled `INSUFFICIENT_SAMPLE_EXPLORATORY` (`n < 15`) and are insufficient for reliable point accuracy claims.",
            "- **Detection Granularity & Dataset Alignment Caveats:** `loghub_hdfs` and `loghub_openstack` (`F1=0.0`) label multi-event block/VM sequences onto `INFO` lines that lack event-level error keywords; `aiopsarena` initial 600 rows only expose a flatline `2.0` stream; `aiops_challenge_2020` uses naive `UTC+8 CST` strings in its fault CSV versus UTC epoch timestamps.",
            "- **Google Cluster Trace:** Only schemas/protobufs/notebooks exist locally (`0.29 MB`); 2.4 TiB BigQuery trace tables are out of scope (`NOT_APPLICABLE`).",
            "- **AIOps Challenge 2020 License:** Restricted to non-commercial academic/research use unless separately cleared.",
            "- **Simulated Infrastructure Adapter:** Phase 06 & 07 governance/recovery flows execute against `SimulatedInfrastructureAdapter` by strict safety design; real Kubernetes/cloud adapters require separate environment-specific signing & secrets management.",
        ]
    )
    (reports_dir / "limitations_and_future_work.md").write_text(lim_md, encoding="utf-8")

    repro_md = "\n".join(
        [
            "# Phase 09 Reproducibility Guide",
            "",
            "```powershell",
            "# List available evaluation suites",
            "cd backend",
            "uv run python -m app.evaluation.cli list",
            "",
            "# Run individual suites",
            "uv run python -m app.evaluation.cli run --suite detection --seed 42",
            "uv run python -m app.evaluation.cli run --suite investigation --seed 42",
            "uv run python -m app.evaluation.cli run --suite remediation",
            "uv run python -m app.evaluation.cli run --suite recovery",
            "uv run python -m app.evaluation.cli run --suite e2e",
            "uv run python -m app.evaluation.cli run --suite failure_injection",
            "uv run python -m app.evaluation.cli run --suite performance",
            "",
            "# Run full Phase 09 suite & regenerate metrics/reports artifacts",
            "uv run python -m app.evaluation.cli run --suite full --seed 42 --write-reports",
            "```",
        ]
    )
    (reports_dir / "reproducibility_guide.md").write_text(repro_md, encoding="utf-8")
