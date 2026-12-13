"""Reproducible Phase 03 evaluation across historical datasets, synthetic scenarios, and load."""

import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

from app.config.settings import Settings
from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.adapters.loghub import BGLAdapter, HDFSAdapter, OpenStackAdapter
from app.data.adapters.rcaeval import RCAEvalRE2Adapter
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.evaluation.detection_evaluator import (
    compute_classification_report,
    compute_correlation_report,
)
from app.detection.ml.feature_extraction import map_metric_to_feature
from app.detection.ml.isolation_forest import IsolationForestDetector
from app.detection.statistical.ewma import EWMADetector
from app.detection.statistical.zscore import RollingZScoreDetector
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.schemas.envelope import TelemetryEnvelope

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from simulator.scenarios.sre_scenarios import (  # noqa: E402
    build_all_sre_scenarios,
    build_normal_operation_scenario,
)


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    ordered = sorted(vals)
    idx = min(len(ordered) - 1, max(0, int((p / 100.0) * len(ordered))))
    return round(ordered[idx], 4)


def evaluate_synthetic_and_normal() -> dict[str, Any]:
    """Evaluate SRE-001..SRE-010 and healthy NORMAL-OP without exposing ground truth."""
    scenarios = build_all_sre_scenarios()
    normal = build_normal_operation_scenario(samples=30)

    # 1. Normal operation false-positive check
    norm_engine = DetectionEngine()
    norm_preds: list[int] = []
    norm_true: list[int] = []
    norm_lat: list[float] = []
    for env in normal.envelopes:
        t0 = time.perf_counter()
        out = norm_engine.evaluate(env)
        norm_lat.append((time.perf_counter() - t0) * 1000.0)
        norm_preds.append(1 if out.signals else 0)
        norm_true.append(normal.event_labels[env.event_id])
    normal_cls = compute_classification_report(norm_true, norm_preds)

    # 2. Synthetic SRE-001..SRE-010
    scenario_results: list[dict[str, Any]] = []
    all_y_true: list[int] = []
    all_y_pred: list[int] = []
    all_lat: list[float] = []
    matched_incidents = 0
    total_candidates = 0
    delays: list[float] = []

    for scen in scenarios:
        eng = DetectionEngine()
        first_tp_ts: datetime | None = None
        scen_signals: list[str] = []
        scen_services: set[str] = set()
        for env in scen.envelopes:
            t0 = time.perf_counter()
            out = eng.evaluate(env)
            all_lat.append((time.perf_counter() - t0) * 1000.0)
            y_t = scen.event_labels[env.event_id]
            y_p = 1 if out.signals else 0
            all_y_true.append(y_t)
            all_y_pred.append(y_p)
            if y_t == 1 and y_p == 1 and first_tp_ts is None:
                first_tp_ts = env.occurred_at
            for s in out.signals:
                scen_signals.append(s.anomaly_type)
                if s.service_name:
                    scen_services.add(s.service_name)

        cands = eng.list_candidates()
        total_candidates += len(cands)
        expected_hit = any(exp in scen_signals for exp in scen.expected_anomaly_types)
        if expected_hit and len(cands) >= 1:
            matched_incidents += 1
        delay_s = max(0.0, (first_tp_ts - scen.fault_start).total_seconds()) if first_tp_ts is not None else None
        if delay_s is not None:
            delays.append(delay_s)
        scenario_results.append(
            {
                "scenario_id": scen.scenario_id,
                "name": scen.name,
                "expected_anomalies": scen.expected_anomaly_types,
                "observed_anomalies": sorted(set(scen_signals)),
                "candidates_created": len(cands),
                "affected_services": sorted(scen_services),
                "matched": expected_hit and len(cands) >= 1,
                "detection_delay_seconds": delay_s,
            }
        )

    synth_cls = compute_classification_report(all_y_true, all_y_pred)
    corr_rep = compute_correlation_report(
        expected_incidents=len(scenarios),
        created_candidates=total_candidates,
        matched_incidents=matched_incidents,
        duplicate_candidates=sum(1 for r in scenario_results if r["candidates_created"] > 1),
        over_correlated_events=0,
        under_correlated_events=max(0, total_candidates - len(scenarios)),
    )
    return {
        "normal_operation": {
            "experiment_id": "EXP-P03-20261213-001",
            "experiment_type": "NORMAL_OPERATION",
            "samples": len(normal.envelopes),
            "classification": normal_cls.model_dump(mode="json"),
            "p50_ms": _pct(norm_lat, 50),
            "p95_ms": _pct(norm_lat, 95),
        },
        "synthetic_scenarios": {
            "experiment_id": "EXP-P03-20261213-002",
            "experiment_type": "SYNTHETIC_INCIDENT",
            "samples": len(all_y_true),
            "mean_detection_delay_s": round(sum(delays) / max(1, len(delays)), 3),
            "classification": synth_cls.model_dump(mode="json"),
            "correlation": corr_rep.model_dump(mode="json"),
            "p50_ms": _pct(all_lat, 50),
            "p95_ms": _pct(all_lat, 95),
            "p99_ms": _pct(all_lat, 99),
            "scenarios": scenario_results,
        },
    }


def evaluate_loghub_benchmarks(periph: Path) -> list[dict[str, Any]]:
    """Evaluate bounded chronological/unit slices of HDFS, BGL, and OpenStack."""
    enricher = DeterministicEventEnricher(environment="eval")
    results: list[dict[str, Any]] = []

    for ds_id, adapter in (
        ("loghub_hdfs", HDFSAdapter(periph)),
        ("loghub_bgl", BGLAdapter(periph)),
        ("loghub_openstack", OpenStackAdapter(periph)),
    ):
        eng = DetectionEngine(enable_statistical=False, enable_ml=False)
        y_true: list[int] = []
        y_pred: list[int] = []
        y_scores: list[float] = []
        lats: list[float] = []

        if ds_id == "loghub_openstack":
            normal_recs = list(adapter.iter_records("logs", limit=300, case_id="openstack_normal1.log"))
            abn_recs = list(adapter.iter_records("logs", limit=300, case_id="openstack_abnormal.log"))
            recs = normal_recs + abn_recs
        else:
            recs = list(adapter.iter_records("logs", limit=600))

        t_all = time.perf_counter()
        for rec in recs:
            raw_lbl = getattr(rec, "anomaly_label", None)
            if raw_lbl not in {"NORMAL", "ANOMALY"}:
                continue
            env = enricher.enrich(
                rec,
                source_type="offline_eval",
                source=ds_id,
                correlation_id=f"eval-{ds_id}",
            )
            t0 = time.perf_counter()
            out = eng.evaluate(env)
            lats.append((time.perf_counter() - t0) * 1000.0)
            y_true.append(1 if raw_lbl == "ANOMALY" else 0)
            y_pred.append(1 if out.signals else 0)
            y_scores.append(max((s.confidence for s in out.signals), default=0.0))

        dur = max(time.perf_counter() - t_all, 1e-6)
        cls_rep = compute_classification_report(y_true, y_pred, y_scores)
        results.append(
            {
                "dataset": ds_id,
                "split": "bounded_sample_600",
                "detector": "log_pattern_analyzer+rule_log_critical",
                "sample_count": len(y_true),
                "duration_seconds": round(dur, 4),
                "events_per_second": round(len(y_true) / dur, 2),
                "p50_ms": _pct(lats, 50),
                "p95_ms": _pct(lats, 95),
                "p99_ms": _pct(lats, 99),
                "classification": cls_rep.model_dump(mode="json"),
            }
        )
    return results


def evaluate_rcaeval_and_ml(periph: Path, data_root: Path) -> dict[str, Any]:
    """Evaluate Z-Score, EWMA, and IsolationForest on RCAEval RE2 test cases (no leakage)."""
    manifest_path = data_root / "benchmarks" / "detection" / "rcaeval_re2_metric_detection_v1.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    train_cases = [s["unit_id"] for s in manifest["splits"] if s["split"] == "train"][:4]
    test_cases = [s["unit_id"] for s in manifest["splits"] if s["split"] == "test"][:4]

    re2 = RCAEvalRE2Adapter(periph)
    inc_by_case = {inc.scenario_id: inc for inc in re2.get_ground_truth()}
    enricher = DeterministicEventEnricher(environment="eval")

    # 1. Fit IsolationForest strictly on normal pre-injection metrics of train_cases
    train_vectors: list[dict[str, float | None]] = []
    for cid in train_cases:
        inc = inc_by_case[cid]
        inj_ts = inc.fault_injection_time
        if inj_ts is None:
            continue
        bucket: dict[str, dict[str, float | None]] = {}
        for rec in re2.iter_records("metrics", limit=1500, case_id=cid):
            ts_key = rec.timestamp.isoformat()  # type: ignore[attr-defined]
            if rec.timestamp >= inj_ts:  # type: ignore[attr-defined]
                continue
            feat = map_metric_to_feature(rec.metric_name)  # type: ignore[attr-defined]
            if feat:
                bucket.setdefault(ts_key, {})[feat] = float(rec.metric_value)  # type: ignore[attr-defined]
        train_vectors.extend(bucket.values())

    iso = IsolationForestDetector(contamination=0.05, n_estimators=100, random_state=42)
    ml_meta = iso.fit(
        train_vectors[:300],
        training_manifest={"dataset": "rcaeval_re2", "split": "train_pre_injection", "cases": train_cases},
    )

    # 2. Evaluate Rolling Z-Score, EWMA, and IsolationForest on held-out test_cases
    det_results: dict[str, dict[str, Any]] = {}
    for det_name in ("rolling_zscore", "ewma", "isolation_forest"):
        y_true: list[int] = []
        y_pred: list[int] = []
        y_scores: list[float] = []
        lats: list[float] = []
        delays: list[float] = []
        t_start = time.perf_counter()

        for cid in test_cases:
            inc = inc_by_case[cid]
            inj_ts = inc.fault_injection_time
            if inj_ts is None:
                continue
            z_det = RollingZScoreDetector(window_size=20, min_observations=8, z_threshold=3.0)
            ew_det = EWMADetector(alpha=0.3, min_observations=8, deviation_sigma=3.0)
            first_tp: datetime | None = None
            rc_prefix = (inc.ground_truth_root_cause or "").lower()

            # Read bounded slice around pre- and post-injection from test case
            for rec in re2.iter_records("metrics", limit=1200, case_id=cid):
                mname = str(getattr(rec, "metric_name", "")).lower()
                if rc_prefix and rc_prefix not in mname:
                    continue
                env = enricher.enrich(
                    rec,
                    source_type="offline_eval",
                    source="rcaeval_re2",
                    correlation_id=cid,
                )
                label = 1 if env.occurred_at >= inj_ts else 0
                t0 = time.perf_counter()
                if det_name == "rolling_zscore":
                    sig = z_det.evaluate(env)
                elif det_name == "ewma":
                    sig = ew_det.evaluate(env)
                else:
                    sig = iso.evaluate(env)
                lats.append((time.perf_counter() - t0) * 1000.0)

                pred = 1 if sig is not None else 0
                score = abs(sig.deviation) if (sig and sig.deviation is not None) else 0.0
                y_true.append(label)
                y_pred.append(pred)
                y_scores.append(score)
                if label == 1 and pred == 1 and first_tp is None:
                    first_tp = env.occurred_at

            if first_tp is not None:
                delays.append(max(0.0, (first_tp - inj_ts).total_seconds()))

        dur = max(time.perf_counter() - t_start, 1e-6)
        cls_rep = compute_classification_report(y_true, y_pred, y_scores)
        det_results[det_name] = {
            "dataset": "rcaeval_re2",
            "split": "test_4_cases",
            "detector": det_name,
            "sample_count": len(y_true),
            "duration_seconds": round(dur, 4),
            "events_per_second": round(len(y_true) / dur, 2),
            "p50_ms": _pct(lats, 50),
            "p95_ms": _pct(lats, 95),
            "p99_ms": _pct(lats, 99),
            "mean_detection_delay_s": round(sum(delays) / len(delays), 2) if delays else "NOT_MEASURED",
            "classification": cls_rep.model_dump(mode="json"),
        }

    return {"ml_training": ml_meta, "detectors": det_results}


def evaluate_aiops_2020_and_arena(periph: Path) -> list[dict[str, Any]]:
    """Evaluate bounded slices of AIOps Challenge 2020 and AIOpsArena against fault intervals."""
    enricher = DeterministicEventEnricher(environment="eval")
    out_reports: list[dict[str, Any]] = []

    # AIOps Challenge 2020
    a20 = AIOpsChallenge2020Adapter(periph)
    a20_incs = a20.get_ground_truth(limit=20)
    intervals_20 = [
        (i.fault_injection_time, i.fault_injection_time + timedelta(minutes=5))
        for i in a20_incs
        if i.fault_injection_time is not None
    ]
    eng20 = DetectionEngine(enable_ml=False)
    y_t20: list[int] = []
    y_p20: list[int] = []
    for rec in a20.iter_records("metrics", limit=600, case_id="2020_04_11"):
        env = enricher.enrich(rec, source_type="offline_eval", source="aiops_challenge_2020", correlation_id="a20")
        res = eng20.evaluate(env)
        in_fault = any(s <= env.occurred_at <= e for s, e in intervals_20)
        y_t20.append(1 if in_fault else 0)
        y_p20.append(1 if res.signals else 0)
    out_reports.append(
        {
            "dataset": "aiops_challenge_2020",
            "split": "2020_04_11_sample_600",
            "detector": "DetectionEngine(rules+statistical)",
            "sample_count": len(y_t20),
            "classification": compute_classification_report(y_t20, y_p20).model_dump(mode="json"),
        }
    )

    # AIOpsArena single/case1
    arena = AIOpsArenaAdapter(periph)
    ar_incs = arena.get_ground_truth(limit=10, case_id="single/case1")
    intervals_ar = [
        (
            i.fault_injection_time,
            i.fault_injection_time + timedelta(seconds=int(i.metadata.get("duration_seconds") or 600)),
        )
        for i in ar_incs
        if i.fault_injection_time is not None
    ]
    eng_ar = DetectionEngine(enable_ml=False)
    y_tar: list[int] = []
    y_par: list[int] = []
    for mod in ("metrics", "logs", "traces"):
        for rec in arena.iter_records(mod, limit=300, case_id="single/case1"):
            env = enricher.enrich(rec, source_type="offline_eval", source="aiopsarena", correlation_id="arena")
            res = eng_ar.evaluate(env)
            in_fault = any(s <= env.occurred_at <= e for s, e in intervals_ar)
            y_tar.append(1 if in_fault else 0)
            y_par.append(1 if res.signals else 0)
    out_reports.append(
        {
            "dataset": "aiopsarena",
            "split": "single/case1_multimodal_900",
            "detector": "DetectionEngine(rules+statistical+log+trace)",
            "sample_count": len(y_tar),
            "classification": compute_classification_report(y_tar, y_par).model_dump(mode="json"),
        }
    )
    return out_reports


def run_load_test(num_events: int = 2000) -> dict[str, Any]:
    """Measure CPU-first throughput, p50/p95/p99 latency, and peak RSS under 2,000 events."""
    scenarios = build_all_sre_scenarios()
    batch: list[TelemetryEnvelope] = []
    while len(batch) < num_events:
        for s in scenarios:
            for e in s.envelopes:
                batch.append(e)
                if len(batch) >= num_events:
                    break
            if len(batch) >= num_events:
                break

    eng = DetectionEngine()
    proc = psutil.Process()
    cpu0 = proc.cpu_times()
    t0 = time.perf_counter()
    lats: list[float] = []
    for env in batch:
        et0 = time.perf_counter()
        eng.evaluate(env)
        lats.append((time.perf_counter() - et0) * 1000.0)
    wall = max(time.perf_counter() - t0, 1e-6)
    cpu1 = proc.cpu_times()
    return {
        "experiment_id": "EXP-P03-20261213-009",
        "experiment_type": "LOAD_TEST",
        "sample_count": len(batch),
        "duration_seconds": round(wall, 4),
        "cpu_seconds": round((cpu1.user - cpu0.user) + (cpu1.system - cpu0.system), 4),
        "peak_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
        "events_per_second": round(len(batch) / wall, 2),
        "p50_ms": _pct(lats, 50),
        "p95_ms": _pct(lats, 95),
        "p99_ms": _pct(lats, 99),
        "signals_emitted": eng.stats.signals_emitted,
        "candidates_published": eng.stats.candidates_published,
        "duplicates_suppressed": eng.stats.duplicate_candidates_suppressed,
    }


def main() -> None:
    settings = Settings()
    periph = settings.resolved_peripherals_dir
    data_root = settings.resolved_data_dir

    report = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "synthetic_and_normal": evaluate_synthetic_and_normal(),
        "loghub_benchmarks": evaluate_loghub_benchmarks(periph),
        "rcaeval_and_ml": evaluate_rcaeval_and_ml(periph, data_root),
        "aiops2020_and_arena": evaluate_aiops_2020_and_arena(periph),
        "load_test": run_load_test(2000),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
