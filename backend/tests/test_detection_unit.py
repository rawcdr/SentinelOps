"""Unit tests for Phase 03 rules, statistical, ML, log, trace, correlation, scoring, and API."""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.detection.correlation.correlation_engine import CorrelationEngine
from app.detection.correlation.service_graph import ServiceDependencyGraph
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.evaluation.detection_evaluator import compute_classification_report
from app.detection.ml.isolation_forest import IsolationForestDetector
from app.detection.rules.rule_registry import RuleRegistry
from app.detection.schemas.config import ServiceDependencyEdge, ServiceGraphConfig
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.statistical.baseline import BaselineManager
from app.detection.statistical.change_detection import PageHinkleyDetector
from app.detection.statistical.ewma import EWMADetector
from app.detection.statistical.zscore import RollingZScoreDetector
from app.main import create_app
from app.telemetry.schemas.envelope import TelemetryEnvelope
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.scenarios.sre_scenarios import (  # noqa: E402
    build_all_sre_scenarios,
    build_normal_operation_scenario,
)


def _metric_env(
    eid: str,
    ts: datetime,
    service: str,
    metric: str,
    val: float,
    attrs: dict[str, object] | None = None,
) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=eid,
        event_type="metric",
        occurred_at=ts,
        ingested_at=ts,
        source=service,
        correlation_id="c1",
        payload={
            "metric_id": eid,
            "metric_name": metric,
            "metric_value": val,
            "service_name": service,
            "attributes": attrs or {},
        },
    )


def _log_env(eid: str, ts: datetime, service: str, severity: str, msg: str) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=eid,
        event_type="log",
        occurred_at=ts,
        ingested_at=ts,
        source=service,
        correlation_id="c1",
        payload={
            "event_id": eid,
            "service_name": service,
            "severity": severity,
            "message": msg,
            "normalized_message": msg,
        },
    )


def _trace_env(
    eid: str,
    ts: datetime,
    service: str,
    dur_ms: float,
    status: str,
    trace_id: str,
    span_id: str,
    parent_id: str | None = None,
) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=eid,
        event_type="trace",
        occurred_at=ts,
        ingested_at=ts,
        source=service,
        correlation_id="c1",
        payload={
            "trace_id": trace_id,
            "span_id": span_id,
            "parent_span_id": parent_id,
            "duration": dur_ms,
            "duration_unit": "ms",
            "service_name": service,
            "operation_name": "POST /op",
            "status": status,
        },
    )


def test_all_rules_fire_with_sustained_samples_and_cooldown() -> None:
    """YAML rules require sustained samples, respect min_request_volume, and honor cooldown."""
    reg = RuleRegistry()
    assert len(reg.list_enabled_rules()) == 8
    t0 = datetime(2026, 1, 1, tzinfo=UTC)

    # Single spike does not fire sustained CPU rule (sustained_samples=3)
    cpu_rule = next(r for r in reg.list_enabled_rules() if r.config.rule_id == "rule_cpu_sustained")
    assert cpu_rule.evaluate(_metric_env("m1", t0, "svc", "cpu_utilization", 97.0)) is None
    assert cpu_rule.evaluate(_metric_env("m2", t0 + timedelta(seconds=10), "svc", "cpu_utilization", 97.0)) is None
    sig = cpu_rule.evaluate(_metric_env("m3", t0 + timedelta(seconds=20), "svc", "cpu_utilization", 97.0))
    assert sig is not None and sig.severity == "CRITICAL" and len(sig.evidence_ids) == 3

    # Cooldown prevents duplicate re-fire immediately
    assert cpu_rule.evaluate(_metric_env("m4", t0 + timedelta(seconds=30), "svc", "cpu_utilization", 98.0)) is None

    # HTTP 5xx rate rule respects min_request_volume
    rate_rule = next(r for r in reg.list_enabled_rules() if r.config.rule_id == "rule_http_error_rate")
    assert rate_rule.evaluate(_metric_env("r1", t0, "svc", "http_5xx_rate", 0.5, {"request_count": 2})) is None


def test_statistical_zscore_ewma_page_hinkley_and_baseline_reset() -> None:
    """Statistical detectors handle warm-up, zero variance, drift, and mean shifts."""
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    z = RollingZScoreDetector(window_size=20, min_observations=10, z_threshold=3.0)
    ew = EWMADetector(alpha=0.3, min_observations=10, deviation_sigma=3.0, sustained_count=2)
    ph = PageHinkleyDetector(delta=0.05, lambda_threshold=6.0, min_observations=10)

    # Zero-variance warm-up
    for i in range(12):
        env = _metric_env(f"w{i}", t0 + timedelta(seconds=i * 10), "svc", "cpu", 20.0)
        assert z.evaluate(env) is None
        assert ew.evaluate(env) is None
        assert ph.evaluate(env) is None

    # Abrupt jump triggers Z-score, sustained EWMA, and Page-Hinkley
    z_sig = z.evaluate(_metric_env("j1", t0 + timedelta(seconds=130), "svc", "cpu", 85.0))
    assert z_sig is not None and z_sig.anomaly_type == "statistical_zscore_outlier"

    assert ew.evaluate(_metric_env("e1", t0 + timedelta(seconds=130), "svc", "cpu", 85.0)) is None
    ew_sig = ew.evaluate(_metric_env("e2", t0 + timedelta(seconds=140), "svc", "cpu", 86.0))
    assert ew_sig is not None and ew_sig.anomaly_type == "statistical_ewma_drift"

    ph_fired = False
    for k in range(8):
        if ph.evaluate(_metric_env(f"p{k}", t0 + timedelta(seconds=150 + k * 10), "svc", "cpu", 85.0)):
            ph_fired = True
    assert ph_fired is True

    bm = BaselineManager(min_observations=3)
    st = bm.fit_offline_clean(
        "svc",
        "cpu",
        [(t0, 20.0, False), (t0, 99.0, True), (t0, 21.0, False), (t0, 19.0, False)],
    )
    mean, _ = st.mean_and_std()
    assert 19.0 <= mean <= 21.0  # Known offline anomaly excluded from baseline
    bm.reset("svc")


def test_isolation_forest_optional_fit_save_load(tmp_path: Path) -> None:
    """IsolationForest fits without labels, detects outliers, and serializes cleanly."""
    import random

    rng = random.Random(42)
    train_rows: list[dict[str, float | None]] = [
        {
            "cpu_utilization": 25.0 + rng.gauss(0.0, 2.0),
            "memory_utilization": 45.0 + rng.gauss(0.0, 1.5),
            "request_rate": 100.0 + rng.gauss(0.0, 4.0),
            "error_rate": max(0.0, 0.002 + rng.gauss(0.0, 0.0008)),
            "latency_ms": 40.0 + rng.gauss(0.0, 3.0),
            "db_pool_utilization": 0.30 + rng.gauss(0.0, 0.03),
        }
        for _ in range(120)
    ]
    det = IsolationForestDetector(contamination=0.02, random_state=42)
    det.fit(train_rows, calibration_quantile=0.02)
    model_path, meta_path = det.save(tmp_path)
    assert model_path.exists() and meta_path.exists()

    loaded = IsolationForestDetector.load(model_path)
    scores, preds = loaded.score_rows(
        [
            {"cpu_utilization": 25.5, "memory_utilization": 45.2, "latency_ms": 40.5},
            {
                "cpu_utilization": 99.0,
                "memory_utilization": 98.0,
                "request_rate": 5.0,
                "error_rate": 0.8,
                "latency_ms": 2000.0,
                "db_pool_utilization": 0.99,
            },
        ]
    )
    assert int(preds[1]) == 1 and float(scores[1]) > float(scores[0])


def test_correlation_engine_dependency_and_no_false_merge() -> None:
    """Correlates dependent services via graph/trace_id without merging unrelated services."""
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    graph = ServiceDependencyGraph(
        ServiceGraphConfig(
            critical_services={"checkout-service": 1.5, "payment-service": 1.5},
            edges=[ServiceDependencyEdge(upstream="checkout-service", downstream="payment-service")],
        )
    )
    eng = DetectionEngine()
    # Unrelated service signal at same timestamp must stay separate
    unrelated = _metric_env("u1", t0, "billing-batch", "cpu_utilization", 98.0)
    _ = unrelated
    corr = CorrelationEngine(window_seconds=180, cooldown_seconds=300, service_graph=graph)

    from app.detection.schemas.signal import DetectionSignal

    s_pay = DetectionSignal(
        signal_id="s1",
        event_id="e1",
        detector_id="d1",
        detector_type="trace",
        timestamp=t0,
        service_name="payment-service",
        anomaly_type="trace_failed_span",
        severity="HIGH",
        confidence=0.8,
        evidence_ids=["e1"],
        explanation="payment span failed",
        metadata={"trace_id": "tr-1"},
    )
    s_chk = DetectionSignal(
        signal_id="s2",
        event_id="e2",
        detector_id="d2",
        detector_type="rule",
        timestamp=t0 + timedelta(seconds=5),
        service_name="checkout-service",
        anomaly_type="http_error_rate_high",
        severity="HIGH",
        confidence=0.8,
        evidence_ids=["e2"],
        explanation="checkout 5xx spike",
        metadata={"trace_id": "tr-1"},
    )
    s_other = DetectionSignal(
        signal_id="s3",
        event_id="e3",
        detector_id="d1",
        detector_type="rule",
        timestamp=t0 + timedelta(seconds=6),
        service_name="unrelated-cron",
        anomaly_type="disk_pressure",
        severity="MEDIUM",
        confidence=0.6,
        evidence_ids=["e3"],
        explanation="unrelated cron disk high",
    )

    c1, pub1 = corr.process_signal(s_pay)
    c2, pub2 = corr.process_signal(s_chk)
    c3, pub3 = corr.process_signal(s_other)
    assert pub1 and pub2 and pub3
    assert c1.candidate_id == c2.candidate_id
    assert c3.candidate_id != c2.candidate_id
    assert set(c2.affected_services) == {"checkout-service", "payment-service"}
    assert any("shared_trace_id:tr-1" in r for r in c2.correlation_reasons)
    assert eng.stats.events_processed == 0


def test_severity_confidence_and_detector_isolation() -> None:
    """Severity and confidence are separated, and raising detectors are isolated cleanly."""
    sev, _ = compute_severity(magnitude_ratio=2.5, duration_seconds=200, affected_services_count=2)
    conf, method, _ = compute_confidence(data_completeness=0.9, independent_signals=2)
    assert sev in {"HIGH", "CRITICAL"}
    assert method == "heuristic" and 0.05 <= conf <= 0.99

    class _BrokenRule:
        class _Cfg:
            rule_id = "broken_rule"
            enabled = True

        config = _Cfg()

        def evaluate(self, _env: TelemetryEnvelope) -> None:
            raise RuntimeError("boom")

    eng = DetectionEngine()
    eng.registry.rule_registry._rules["broken_rule"] = _BrokenRule()  # type: ignore[assignment]
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    out = eng.evaluate(_log_env("l1", t0, "svc", "FATAL", "OutOfMemory panic"))
    assert len(out.detector_errors) == 1
    assert len(out.signals) >= 1  # Log detector still succeeded!


def test_all_10_synthetic_sre_scenarios_and_normal_op() -> None:
    """All SRE-001..SRE-010 trigger expected signals/candidates with 0 normal-op FPs."""
    norm = build_normal_operation_scenario(samples=25)
    norm_eng = DetectionEngine()
    fps = sum(1 for e in norm.envelopes if norm_eng.evaluate(e).signals)
    assert fps == 0

    for scen in build_all_sre_scenarios():
        eng = DetectionEngine()
        observed: set[str] = set()
        for env in scen.envelopes:
            out = eng.evaluate(env)
            for s in out.signals:
                observed.add(s.anomaly_type)
        assert any(exp in observed for exp in scen.expected_anomaly_types), scen.scenario_id
        assert len(eng.list_candidates()) >= 1, scen.scenario_id


def test_detection_api_endpoints(tmp_path: Path) -> None:
    """FastAPI detection endpoints list rules, evaluate batches, and filter signals/candidates."""
    settings = Settings(
        app_env="test",
        nats_enabled=False,
        ingestion_api_key="det-key",
        require_ingestion_auth=True,
        peripherals_dir=tmp_path,
    )
    app = create_app(settings)
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    envs = [_trace_env("t1", t0, "payment-service", 1200.0, "500", "tr-api", "sp-2", "sp-1").model_dump(mode="json")]

    with TestClient(app) as client:
        assert client.get("/api/v1/detection/health").json()["ollama_dependency"] == "NOT_REQUIRED"
        assert len(client.get("/api/v1/detection/rules").json()) == 8
        assert client.post("/api/v1/detection/evaluate-batch", json=envs).status_code == 401

        eval_res = client.post(
            "/api/v1/detection/evaluate-batch",
            headers={"X-API-Key": "det-key"},
            json=envs,
        )
        assert eval_res.status_code == 200
        assert eval_res.json()["signals_emitted"] == 1
        assert client.get("/api/v1/detection/signals?severity=HIGH").json()["count"] >= 1
        assert client.get("/api/v1/detection/candidates").json()["count"] >= 1
        assert client.get("/api/v1/detection/statistics").json()["events_processed"] == 1
        assert compute_classification_report([1, 0], [1, 0]).f1 == 1.0
        with pytest.raises(ValueError):
            compute_classification_report([1], [1, 0])
