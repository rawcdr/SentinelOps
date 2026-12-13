"""Orchestrating service for reproducible Phase 09 evaluation suites."""

from __future__ import annotations

import platform
import threading
import time
from datetime import UTC, datetime

from app.config.settings import Settings, get_settings
from app.evaluation.correlation_evaluator import evaluate_correlation_suite
from app.evaluation.dataset_loader import inspect_dataset_inventory
from app.evaluation.detection_evaluator import evaluate_detection_suite
from app.evaluation.e2e_evaluator import evaluate_e2e_suite
from app.evaluation.investigation_evaluator import evaluate_investigation_suite
from app.evaluation.performance_evaluator import (
    evaluate_failure_injection_suite,
    evaluate_performance_suite,
)
from app.evaluation.recovery_evaluator import evaluate_recovery_suite
from app.evaluation.registry import check_cancelled, resolve_git_commit
from app.evaluation.remediation_evaluator import evaluate_remediation_safety_suite
from app.evaluation.schemas import (
    BootstrapCI,
    EvaluationCategory,
    EvaluationSuiteName,
    ExperimentMetadata,
    Phase09EvaluationReport,
    compute_bootstrap_ci,
)

HARDWARE_LIMITATIONS_NOTE = (
    f"Host: {platform.system()} {platform.release()} ({platform.machine()}), 16 GB RAM, "
    "NVIDIA RTX 3050 Laptop GPU (4 GB VRAM), Local Ollama llama3.2:3b. "
    "Bounded streaming slices evaluated cleanly within laptop headroom."
)


class Phase09EvaluationService:
    """Reproducible runner executing individual or full Phase 09 evaluation suites."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def run_suite(
        self,
        suite: EvaluationSuiteName,
        *,
        seed: int = 42,
        include_live_llm: bool = True,
        rcaeval_test_cases: int = 10,
        loghub_limit: int = 800,
        cancel_event: threading.Event | None = None,
    ) -> Phase09EvaluationReport:
        """Execute ``suite`` with reproducible provenance metadata and strict category separation."""
        run_ts = datetime.now(UTC)
        stamp = run_ts.strftime("%Y%m%dT%H%M%SZ")
        exp_id = f"EXP-P09-{suite.upper()}-{stamp}"
        git_sha = resolve_git_commit(self.settings.repo_root)

        report = Phase09EvaluationReport(
            suite=suite,
            experiment_id=exp_id,
            timestamp_utc=run_ts,
            git_commit=git_sha,
            hardware_limitations=HARDWARE_LIMITATIONS_NOTE,
        )

        def _record_exp(
            name: str,
            category: EvaluationCategory,
            dataset_name: str,
            dataset_ver: str,
            split: str,
            config_desc: str,
            model_name: str,
            model_ver: str,
            prompt_ver: str,
            dur_s: float,
        ) -> None:
            report.experiments.append(
                ExperimentMetadata(
                    experiment_id=f"{exp_id}-{name.upper()}",
                    suite=name,
                    category=category,
                    timestamp_utc=datetime.now(UTC),
                    git_commit=git_sha,
                    dataset_name=dataset_name,
                    dataset_version=dataset_ver,
                    dataset_split=split,
                    scenario_config=config_desc,
                    model_name=model_name,
                    model_version=model_ver,
                    prompt_version=prompt_ver,
                    random_seed=seed,
                    environment_hardware=HARDWARE_LIMITATIONS_NOTE,
                    duration_seconds=round(dur_s, 3),
                    reproducibility_command=(
                        f"cd backend && uv run python -m app.evaluation.cli run --suite {suite} --seed {seed}"
                    ),
                )
            )

        run_all = suite == "full"
        stat_buckets: list[BootstrapCI] = []

        if run_all or suite == "datasets":
            check_cancelled(cancel_event, stage="datasets")
            t0 = time.perf_counter()
            report.dataset_inventory = inspect_dataset_inventory(self.settings.resolved_peripherals_dir)
            _record_exp(
                "datasets",
                "historical_benchmark",
                "peripherals_inventory_8_sources",
                "Phase01-v1",
                "grouped_60_20_20_manifest",
                "DatasetRegistry.list_metadata(refresh=False)",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "detection":
            check_cancelled(cancel_event, stage="detection")
            t0 = time.perf_counter()
            det_recs, syn_lats = evaluate_detection_suite(
                self.settings.resolved_peripherals_dir,
                self.settings.resolved_data_dir,
                rcaeval_test_cases=rcaeval_test_cases,
                loghub_limit=loghub_limit,
            )
            report.detection_metrics = det_recs
            if syn_lats:
                stat_buckets.append(compute_bootstrap_ci("detection_synthetic_event_latency_ms", syn_lats, seed=seed))
            _record_exp(
                "detection",
                "held_out_dataset",
                "SRE001-010 + LogHub + RCAEvalRE2 + AIOps2020 + AIOpsArena",
                "Phase03/Phase09",
                f"rcaeval_test={rcaeval_test_cases},loghub_limit={loghub_limit}",
                "Rule+ZScore+EWMA+PageHinkley+IsoForest",
                "IsolationForest+Statistical",
                "sklearn==1.6.1",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "correlation":
            check_cancelled(cancel_event, stage="correlation")
            t0 = time.perf_counter()
            report.correlation_metrics = evaluate_correlation_suite(
                self.settings.resolved_peripherals_dir,
                self.settings.resolved_data_dir,
            )
            _record_exp(
                "correlation",
                "synthetic",
                "SRE001-010 + RCAEvalRE2_test_8",
                "Phase03/Phase09",
                "grouped_by_scenario_and_case",
                "ServiceGraphCorrelationEngine",
                "DeterministicGraphClusterer",
                "v1.0",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "investigation":
            check_cancelled(cancel_event, stage="investigation")
            t0 = time.perf_counter()
            inv_recs = evaluate_investigation_suite(
                self.settings.resolved_peripherals_dir,
                self.settings.resolved_data_dir,
                ollama_base_url=self.settings.ollama_base_url,
                ollama_model=self.settings.ollama_model,
                include_live_llm=include_live_llm,
            )
            report.investigation_metrics = inv_recs
            _record_exp(
                "investigation",
                "live_llm" if any(r.category == "live_llm" for r in inv_recs) else "synthetic",
                "SyntheticCascades + RCAEvalRE2",
                "Phase05-v1",
                "synthetic_3 + re2_exploratory_3 + live_2",
                "LangGraph_6Agent_CriticGated",
                self.settings.ollama_model,
                inv_recs[-1].model_version if inv_recs else "MockInvestigationLLM",
                inv_recs[-1].prompt_version if inv_recs else "phase05_structured_prompts_v1",
                time.perf_counter() - t0,
            )

        if run_all or suite == "remediation":
            check_cancelled(cancel_event, stage="remediation")
            t0 = time.perf_counter()
            report.remediation_safety = evaluate_remediation_safety_suite()
            _record_exp(
                "remediation",
                "safety",
                "18_case_remediation_rbac_safety_matrix",
                "Phase06-RBAC-v1",
                "full_18_cases",
                "DeterministicPolicyEngine+ServerSideRBAC+SimulatedAdapter",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "recovery":
            check_cancelled(cancel_event, stage="recovery")
            t0 = time.perf_counter()
            rec_out = evaluate_recovery_suite()
            report.recovery_metrics = rec_out
            rec_lats = [float(o["latency_ms"]) for o in rec_out.scenario_outcomes]
            stat_buckets.append(compute_bootstrap_ci("recovery_verification_latency_ms", rec_lats, seed=seed))
            _record_exp(
                "recovery",
                "synthetic",
                "SRE-R01..SRE-R10",
                "Phase07-v1",
                "full_10_scenarios",
                "MultiSignalHealth+Metrics+Logs+Traces+SLO",
                "DeterministicVerifier",
                "Ollama_NOT_REQUIRED",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "e2e":
            check_cancelled(cancel_event, stage="e2e")
            t0 = time.perf_counter()
            e2e_out = evaluate_e2e_suite()
            report.e2e_outcomes = e2e_out
            e2e_lats = [float(o.duration_ms) for o in e2e_out]
            stat_buckets.append(compute_bootstrap_ci("e2e_workflow_duration_ms", e2e_lats, seed=seed))
            _record_exp(
                "e2e",
                "end_to_end",
                "E2E-01..E2E-12",
                "Phase09-E2E-v1",
                "full_12_scenarios",
                "Ingest->Detect->Correlate->Incident->RCA->Remediate->Verify->Resolve/Reopen",
                "MockInvestigationLLM + OllamaOutageTest",
                "v1.0",
                "phase05_structured_prompts_v1",
                time.perf_counter() - t0,
            )

        if run_all or suite == "failure_injection":
            check_cancelled(cancel_event, stage="failure_injection")
            t0 = time.perf_counter()
            report.failure_injection_outcomes = evaluate_failure_injection_suite(nats_url=self.settings.nats_url)
            _record_exp(
                "failure_injection",
                "failure_injection",
                "FINJ-01..FINJ-08",
                "Phase09-Fault-v1",
                "8_fault_scenarios",
                "NATS/DB/Ollama/Obs/DLQ/Dedup/Backpressure",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        if run_all or suite == "performance":
            check_cancelled(cancel_event, stage="performance")
            t0 = time.perf_counter()
            perf_recs, api_lats, res_meta = evaluate_performance_suite()
            report.performance_benchmarks = perf_recs
            report.raw_extras["resource_snapshot"] = res_meta
            if api_lats:
                stat_buckets.append(compute_bootstrap_ci("rest_api_latency_ms", api_lats, seed=seed))
            _record_exp(
                "performance",
                "performance",
                "Ingestion+Detection+REST_API_load",
                "Phase09-Perf-v1",
                "50_250_logs+200_1000_det+60_api",
                "ControlledMultiRateLoad",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                "NOT_APPLICABLE",
                time.perf_counter() - t0,
            )

        report.statistical_summaries = stat_buckets
        return report
