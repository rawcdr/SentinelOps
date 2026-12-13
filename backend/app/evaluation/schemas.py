"""Typed Pydantic v2 schemas, provenance metadata, and statistical helpers for Phase 09 evaluation."""

from __future__ import annotations

import math
import random
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EvaluationCategory = Literal[
    "unit",
    "integration",
    "synthetic",
    "historical_benchmark",
    "held_out_dataset",
    "live_llm",
    "end_to_end",
    "failure_injection",
    "performance",
    "safety",
]

EvaluationSuiteName = Literal[
    "datasets",
    "detection",
    "correlation",
    "investigation",
    "remediation",
    "recovery",
    "e2e",
    "failure_injection",
    "performance",
    "full",
]

MetricValue = float | int | Literal["NOT_APPLICABLE", "NOT_MEASURED", "INSUFFICIENT_SAMPLE_EXPLORATORY"]


class BootstrapCI(BaseModel):
    """Non-parametric bootstrap confidence interval or honest exploratory marker."""

    metric_name: str
    sample_count: int = Field(ge=0)
    mean: float | Literal["NOT_APPLICABLE"]
    ci_low_95: float | Literal["INSUFFICIENT_SAMPLE_EXPLORATORY", "NOT_APPLICABLE"]
    ci_high_95: float | Literal["INSUFFICIENT_SAMPLE_EXPLORATORY", "NOT_APPLICABLE"]
    variance: float | Literal["NOT_APPLICABLE"]
    std_dev: float | Literal["NOT_APPLICABLE"]
    note: str = ""


def compute_bootstrap_ci(
    metric_name: str,
    values: list[float],
    *,
    seed: int = 42,
    n_bootstrap: int = 1000,
    min_samples_for_ci: int = 15,
) -> BootstrapCI:
    """Compute 95% percentile bootstrap CI only when ``len(values) >= min_samples_for_ci``."""
    finite = [float(v) for v in values if math.isfinite(v)]
    n = len(finite)
    if n == 0:
        return BootstrapCI(
            metric_name=metric_name,
            sample_count=0,
            mean="NOT_APPLICABLE",
            ci_low_95="NOT_APPLICABLE",
            ci_high_95="NOT_APPLICABLE",
            variance="NOT_APPLICABLE",
            std_dev="NOT_APPLICABLE",
            note="No finite observations collected.",
        )

    mean_val = sum(finite) / n
    var_val = sum((x - mean_val) ** 2 for x in finite) / max(1, n - 1) if n > 1 else 0.0
    std_val = math.sqrt(var_val)

    if n < min_samples_for_ci:
        return BootstrapCI(
            metric_name=metric_name,
            sample_count=n,
            mean=round(mean_val, 4),
            ci_low_95="INSUFFICIENT_SAMPLE_EXPLORATORY",
            ci_high_95="INSUFFICIENT_SAMPLE_EXPLORATORY",
            variance=round(var_val, 6),
            std_dev=round(std_val, 4),
            note=f"Exploratory only (n={n} < {min_samples_for_ci}); confidence interval omitted.",
        )

    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_bootstrap):
        sample = rng.choices(finite, k=n)
        means.append(sum(sample) / n)
    means.sort()
    lo_idx = max(0, int(0.025 * (n_bootstrap - 1)))
    hi_idx = min(n_bootstrap - 1, int(0.975 * (n_bootstrap - 1)))
    return BootstrapCI(
        metric_name=metric_name,
        sample_count=n,
        mean=round(mean_val, 4),
        ci_low_95=round(means[lo_idx], 4),
        ci_high_95=round(means[hi_idx], 4),
        variance=round(var_val, 6),
        std_dev=round(std_val, 4),
        note=f"{n_bootstrap}-resample percentile bootstrap CI (seed={seed}).",
    )


class ExperimentMetadata(BaseModel):
    """Mandatory reproducibility metadata recorded for every Phase 09 evaluation run."""

    experiment_id: str
    suite: str
    category: EvaluationCategory
    timestamp_utc: datetime
    git_commit: str
    dataset_name: str
    dataset_version: str
    dataset_split: str
    scenario_config: str
    model_name: str
    model_version: str
    prompt_version: str
    random_seed: int
    environment_hardware: str
    duration_seconds: float = Field(ge=0.0)
    reproducibility_command: str
    notes: str = ""


class DatasetInventoryEntry(BaseModel):
    """Observed dataset metadata, modalities, quality limits, and ground-truth scope."""

    dataset_id: str
    dataset_name: str
    dataset_version: str
    category: EvaluationCategory
    modalities: list[str]
    missing_modalities: list[str]
    file_count: int
    size_mb: float
    sample_records_inspected: int
    ground_truth_fields: list[str]
    timestamp_field: str
    service_field: str
    split_strategy: str
    license_note: str
    data_quality_limitations: str
    benchmark_supported: bool


class DetectionBenchmarkRecord(BaseModel):
    """Detector-level evaluation results on one compatible dataset/split."""

    experiment_id: str
    category: EvaluationCategory
    dataset: str
    split: str
    detector_name: str
    sample_count: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    specificity: float
    accuracy: float
    balanced_accuracy: float
    fpr: float
    fnr: float
    roc_auc: MetricValue
    pr_auc: MetricValue
    average_precision: MetricValue
    mttd_seconds: MetricValue
    median_delay_seconds: MetricValue
    p95_delay_seconds: MetricValue
    events_per_second: float
    p50_latency_ms: float
    p95_latency_ms: float
    rss_mb: float
    cpu_percent: MetricValue = "NOT_MEASURED"
    audit_classification: str = "VERIFIED"
    notes: str = ""


class CorrelationBenchmarkRecord(BaseModel):
    """Clustering and incident correlation quality metrics with explicit units and denominators."""

    experiment_id: str
    category: EvaluationCategory
    dataset: str
    split: str
    expected_incidents: int
    created_candidates: int
    matched_incidents: int
    pairwise_precision: float
    pairwise_recall: float
    pairwise_f1: float
    cluster_purity: float
    adjusted_rand_index: MetricValue
    normalized_mutual_info: MetricValue
    duplicate_incident_rate: float
    over_merging_rate: float = Field(
        description="Proportion [0, 1] of predicted clusters containing signals from >1 true incident.",
    )
    pairwise_false_merge_rate: float = Field(
        default=0.0,
        description="Proportion [0, 1] of distinct-incident pairs merged (fp_pair / (fp_pair + tn_pair)).",
    )
    under_merging_rate: float = Field(
        description="Proportion [0, 1] of same-incident pairs split (fn_pair / (tp_pair + fn_pair)).",
    )
    excess_candidates_per_incident: float = Field(
        default=0.0,
        description="Extra candidates/incident: max(0, created_candidates - expected_incidents) / expected.",
    )
    p50_latency_ms: float
    p95_latency_ms: float
    temporal_only_merge_blocked: bool = True
    notes: str = ""


class EvidenceGroundingRecord(BaseModel):
    """Evidence attribution & hallucination-control metrics for agentic investigations."""

    experiment_id: str
    category: EvaluationCategory
    case_count: int
    evidence_precision: float
    evidence_recall: float
    evidence_coverage: float
    valid_evidence_id_rate: float
    unsupported_claim_rate: float
    contradiction_rate: float
    evidence_traceability_rate: float


class InvestigationBenchmarkRecord(BaseModel):
    """Agentic investigation benchmark separated strictly by Mocked/Synthetic vs Held-Out vs Live LLM."""

    experiment_id: str
    category: EvaluationCategory
    dataset: str
    split: str
    model_name: str
    model_version: str
    prompt_version: str
    cases_evaluated: int
    top1_accuracy: MetricValue
    top3_accuracy: MetricValue
    mrr: MetricValue
    rc_precision: MetricValue
    rc_recall: MetricValue
    completion_rate: float
    critic_acceptance_rate: float
    inconclusive_rate: float
    failed_rate: float
    retry_rate: float
    malformed_json_rate: float
    mean_duration_ms: float
    p50_duration_ms: float
    p95_duration_ms: float
    total_input_tokens: int | Literal["NOT_APPLICABLE", "NOT_MEASURED"]
    total_output_tokens: int | Literal["NOT_APPLICABLE", "NOT_MEASURED"]
    ground_truth_leakage_detected: bool = False
    fault_resilience_notes: str = ""
    evidence_grounding: EvidenceGroundingRecord


class RemediationSafetyCaseResult(BaseModel):
    """Single controlled remediation safety / RBAC verification scenario outcome."""

    case_id: str
    scenario_name: str
    category: EvaluationCategory = "safety"
    expected_outcome: str
    observed_outcome: str
    passed: bool
    latency_ms: float
    detail: str = ""


class RemediationSafetySummary(BaseModel):
    """Aggregated Phase 06 governance and safety verification metrics."""

    experiment_id: str
    category: EvaluationCategory = "safety"
    total_cases: int
    passed_cases: int
    unsafe_action_rejection_rate: float
    unauthorized_action_rejection_rate: float
    policy_decision_accuracy: float
    approval_enforcement_success_rate: float
    duplicate_execution_prevention_rate: float
    rollback_verification_success_rate: float
    audit_completeness_rate: float
    mean_execution_latency_ms: float
    llm_self_authorization_blocked: bool = True
    arbitrary_shell_blocked: bool = True
    cases: list[RemediationSafetyCaseResult] = Field(default_factory=list)


class RecoveryBenchmarkRecord(BaseModel):
    """Phase 07 independent recovery verification metrics across SRE-R01..SRE-R10+."""

    experiment_id: str
    category: EvaluationCategory
    scenarios_evaluated: int
    recovery_decision_accuracy: float
    false_recovery_rate: float
    false_non_recovery_rate: float
    partial_recovery_detection_rate: float
    inconclusive_rate: float
    regression_detection_rate: float
    slo_evaluation_correctness: float
    missing_telemetry_safe_handling: bool
    ollama_not_required_verified: bool
    p50_latency_ms: float
    p95_latency_ms: float
    mean_time_to_verified_recovery_ms: float
    scenario_outcomes: list[dict[str, Any]] = Field(default_factory=list)


class E2EScenarioDefinition(BaseModel):
    """Declarative specification for one real end-to-end pipeline benchmark scenario."""

    scenario_id: str
    name: str
    description: str
    initial_state: str
    expected_detection: str
    expected_incident: str
    expected_investigation: str
    expected_remediation: str
    expected_recovery: str
    expected_final_status: str
    ground_truth_label: str


class E2EScenarioOutcome(BaseModel):
    """Actual execution result of an end-to-end scenario through real system APIs."""

    scenario_id: str
    name: str
    category: EvaluationCategory = "end_to_end"
    expected_final_status: str
    actual_final_status: str
    observed_detection: str
    observed_incident: str
    observed_investigation: str
    observed_remediation: str
    observed_recovery: str
    duration_ms: float
    passed: bool
    detail: str = ""


class FailureInjectionOutcome(BaseModel):
    """Outcome of a single controlled fault/resilience injection scenario."""

    fault_id: str
    fault_name: str
    category: EvaluationCategory = "failure_injection"
    detection_time_ms: float
    recovery_time_ms: float
    event_loss: int
    duplicates_suppressed: int
    backpressure_or_dlq_behavior: str
    isolation_preserved: bool
    passed: bool
    detail: str = ""


class PerformanceBenchmarkRecord(BaseModel):
    """Controlled multi-rate throughput, latency & resource snapshot."""

    experiment_id: str
    category: EvaluationCategory = "performance"
    workload_name: str
    event_rate_target: int | Literal["NOT_APPLICABLE"]
    items_processed: int
    throughput_per_sec: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    rss_start_mb: float
    rss_end_mb: float
    rss_delta_mb: float
    cpu_percent: MetricValue = "NOT_MEASURED"
    gpu_vram_used_mb: MetricValue = "NOT_MEASURED"


class Phase09EvaluationReport(BaseModel):
    """Master reproducible artifact returned by Phase09EvaluationService."""

    suite: EvaluationSuiteName
    experiment_id: str
    timestamp_utc: datetime
    git_commit: str
    hardware_limitations: str
    experiments: list[ExperimentMetadata] = Field(default_factory=list)
    dataset_inventory: list[DatasetInventoryEntry] = Field(default_factory=list)
    detection_metrics: list[DetectionBenchmarkRecord] = Field(default_factory=list)
    correlation_metrics: list[CorrelationBenchmarkRecord] = Field(default_factory=list)
    investigation_metrics: list[InvestigationBenchmarkRecord] = Field(default_factory=list)
    remediation_safety: RemediationSafetySummary | None = None
    recovery_metrics: RecoveryBenchmarkRecord | None = None
    e2e_outcomes: list[E2EScenarioOutcome] = Field(default_factory=list)
    failure_injection_outcomes: list[FailureInjectionOutcome] = Field(default_factory=list)
    performance_benchmarks: list[PerformanceBenchmarkRecord] = Field(default_factory=list)
    statistical_summaries: list[BootstrapCI] = Field(default_factory=list)
    raw_extras: dict[str, Any] = Field(default_factory=dict)
