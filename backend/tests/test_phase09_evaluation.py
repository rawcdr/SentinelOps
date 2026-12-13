"""Phase 09 Unit, Anti-Leakage, E2E, Safety, Resilience & Reporting Verification Tests."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.evaluation.cli import main as eval_cli_main
from app.evaluation.correlation_evaluator import _pairwise_and_cluster_metrics, verify_temporal_only_isolation
from app.evaluation.e2e_evaluator import E2E_SCENARIO_DEFINITIONS, evaluate_e2e_suite
from app.evaluation.ground_truth import (
    assert_no_label_leakage,
    strip_ground_truth_from_dict,
    strip_ground_truth_from_envelope,
)
from app.evaluation.performance_evaluator import evaluate_failure_injection_suite
from app.evaluation.recovery_evaluator import evaluate_recovery_suite
from app.evaluation.registry import EvaluationCancelledError
from app.evaluation.remediation_evaluator import evaluate_remediation_safety_suite
from app.evaluation.report_generator import export_phase09_artifacts
from app.evaluation.schemas import compute_bootstrap_ci
from app.evaluation.service import Phase09EvaluationService
from app.evaluation.splitting import grouped_train_val_test_split, verify_disjoint_splits
from app.telemetry.schemas.envelope import TelemetryEnvelope


def test_leakage_stripping_splits_and_bootstrap_ci() -> None:
    """Verify anti-leakage stripping, disjoint splits, and small-sample exploratory CI guards."""
    dirty = {
        "metric_name": "cpu_utilization",
        "metric_value": 92.0,
        "ground_truth_root_cause": "checkout-service",
        "nested": {"anomaly_label": "ANOMALY", "host": "h1"},
    }
    cleaned = strip_ground_truth_from_dict(dirty)
    assert "ground_truth_root_cause" not in cleaned
    assert "anomaly_label" not in cleaned["nested"]
    assert_no_label_leakage(cleaned, context="unit_clean")

    with pytest.raises(AssertionError):
        assert_no_label_leakage(dirty, context="unit_dirty")

    env = TelemetryEnvelope(
        event_id="leak-1",
        event_type="metric",
        occurred_at=datetime.now(UTC),
        ingested_at=datetime.now(UTC),
        source="unit",
        correlation_id="c1",
        payload=dirty,
    )
    clean_env = strip_ground_truth_from_envelope(env)
    assert_no_label_leakage(clean_env.payload, context="envelope")

    s1 = grouped_train_val_test_split([f"case_{i}" for i in range(20)], dataset_id="ds", seed=42)
    s2 = grouped_train_val_test_split([f"case_{i}" for i in range(20)], dataset_id="ds", seed=42)
    assert s1 == s2
    with pytest.raises(ValueError):
        verify_disjoint_splits(["a", "b"], ["b", "c"], ["d"])

    small_ci = compute_bootstrap_ci("small", [1.0, 2.0, 3.0], min_samples_for_ci=15)
    assert small_ci.ci_low_95 == "INSUFFICIENT_SAMPLE_EXPLORATORY"
    assert small_ci.ci_high_95 == "INSUFFICIENT_SAMPLE_EXPLORATORY"

    empty_ci = compute_bootstrap_ci("empty", [])
    assert empty_ci.mean == "NOT_APPLICABLE"

    valid_ci = compute_bootstrap_ci("valid", [float(i) for i in range(20)], seed=42, min_samples_for_ci=15)
    assert isinstance(valid_ci.ci_low_95, float)
    assert isinstance(valid_ci.ci_high_95, float)
    assert valid_ci.ci_low_95 <= float(valid_ci.mean) <= valid_ci.ci_high_95


def test_correlation_metrics_and_temporal_isolation() -> None:
    """Verify pairwise P/R/F1, Purity, ARI, NMI and anti-temporal-merge guard."""
    pp, pr, pf, purity, ari, nmi = _pairwise_and_cluster_metrics(
        ["inc1", "inc1", "inc2", "inc2"],
        ["c1", "c1", "c2", "c2"],
    )
    assert pp == 1.0 and pr == 1.0 and pf == 1.0
    assert purity == 1.0 and ari == 1.0 and nmi == 1.0
    assert verify_temporal_only_isolation()


def test_remediation_safety_and_recovery_matrices() -> None:
    """Verify all 18 remediation safety/RBAC cases and 10 SRE-R01..R10 recovery scenarios pass."""
    rem = evaluate_remediation_safety_suite()
    assert rem.total_cases == 18
    assert rem.passed_cases == 18, [c.model_dump() for c in rem.cases if not c.passed]
    assert rem.unsafe_action_rejection_rate == 1.0
    assert rem.unauthorized_action_rejection_rate == 1.0

    rec = evaluate_recovery_suite()
    assert rec.scenarios_evaluated == 10
    assert rec.recovery_decision_accuracy == 1.0
    assert rec.false_recovery_rate == 0.0
    assert rec.missing_telemetry_safe_handling


def test_e2e_12_scenarios_and_failure_injection() -> None:
    """Verify 12 E2E workflows and 8 controlled failure injection cases pass end-to-end."""
    assert len(E2E_SCENARIO_DEFINITIONS) >= 10
    e2e = evaluate_e2e_suite()
    assert len(e2e) == 12
    assert all(o.passed for o in e2e), [o.model_dump() for o in e2e if not o.passed]

    finj = evaluate_failure_injection_suite()
    assert len(finj) >= 7
    assert all(f.passed for f in finj), [f.model_dump() for f in finj if not f.passed]


def test_service_cancellation_cli_and_report_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify evaluation cancellation, CLI list/run, and artifact export cleanly."""
    svc = Phase09EvaluationService(Settings(app_env="test", nats_enabled=False))
    cancel_evt = threading.Event()
    cancel_evt.set()
    with pytest.raises(EvaluationCancelledError):
        svc.run_suite("remediation", cancel_event=cancel_evt)

    assert eval_cli_main(["list"]) == 0
    listed = capsys.readouterr().out
    assert "remediation" in listed and "e2e" in listed

    report = svc.run_suite("remediation", seed=42, include_live_llm=False)
    assert report.remediation_safety is not None
    assert len(report.experiments) == 1
    assert report.experiments[0].random_seed == 42

    p09_dir = tmp_path / "phase_09_evaluation"
    rep_dir = tmp_path / "reports"
    paths = export_phase09_artifacts(report, phase09_dir=p09_dir, reports_dir=rep_dir)
    assert paths["metrics_json"].exists()
    assert (p09_dir / "remediation_safety_metrics.csv").exists()
    assert (rep_dir / "final_benchmark_report.md").exists()
    assert (rep_dir / "reproducibility_guide.md").exists()
    loaded = json.loads(paths["metrics_json"].read_text(encoding="utf-8"))
    assert loaded["remediation_safety"]["passed_cases"] == 18
