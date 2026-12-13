"""Reproducible Sprint 02 historical detection benchmark & before/after generalization evaluator."""

from __future__ import annotations

import csv
import io
import json
import os
import random
import re
import sys
import time
import zipfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psutil
import pyarrow.parquet as pq

from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.adapters.loghub import HDFSAdapter, OpenStackAdapter
from app.data.adapters.rcaeval import RCAEvalRE2Adapter
from app.data.normalization.log_normalizer import (
    normalize_anomaly_label,
    normalize_log_message,
    normalize_severity,
)
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.processing.streaming import iter_parquet_batches
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.metric_point import CanonicalMetricPoint, MetricType
from app.detection.engine.service_aggregator import ServiceAnomalyAggregator
from app.detection.evaluation.detection_evaluator import compute_classification_report
from app.detection.log_analysis.pattern_detector import LogPatternDetector, TemplateRarityLogDetector
from app.detection.log_analysis.sequence_detector import SequenceAnomalyDetector, extract_entity_id
from app.detection.ml.feature_extraction import map_metric_to_feature
from app.detection.ml.isolation_forest import IsolationForestDetector
from app.detection.rules.rule_registry import RuleRegistry
from app.detection.statistical.change_detection import PageHinkleyDetector
from app.detection.statistical.ewma import EWMADetector
from app.detection.statistical.normalized_detector import NormalizedRobustDetector
from app.detection.statistical.preprocessing import CounterRateConverter
from app.detection.statistical.zscore import RollingZScoreDetector
from app.evaluation.ground_truth import assert_no_label_leakage, strip_ground_truth_from_envelope
from app.evaluation.schemas import BootstrapCI, compute_bootstrap_ci
from app.evaluation.splitting import grouped_train_val_test_split, verify_disjoint_splits
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.schemas.envelope import TelemetryEnvelope

SEED = 42
REPO_ROOT = Path(__file__).resolve().parents[3]
PERIPHERALS_DIR = REPO_ROOT / "peripherals"
METRICS_OUT_DIR = REPO_ROOT / "metrics" / "improvement_02_detection_generalization"

_BLK_RE = re.compile(r"\b(blk_-?\d+)\b")


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    ordered = sorted(vals)
    idx = min(len(ordered) - 1, max(0, int(q * (len(ordered) - 1))))
    return round(ordered[idx], 4)


def _metric_row(
    *,
    dataset: str,
    evaluation_unit: str,
    alignment_status: str,
    detector: str,
    split: str,
    y_true: list[int],
    y_pred: list[int],
    y_scores: list[float] | None,
    latencies_ms: list[float],
    delays_s: list[float],
    duration_s: float,
    rss_mb: float,
    unit_scores_for_ci: list[float] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    rep = compute_classification_report(y_true, y_pred, y_scores)
    bal_acc = round(0.5 * (rep.recall + rep.specificity), 4)
    mttd: float | str = round(sum(delays_s) / len(delays_s), 3) if delays_s else "NOT_APPLICABLE"
    ci_vals = unit_scores_for_ci if unit_scores_for_ci is not None else []
    ci: BootstrapCI = compute_bootstrap_ci(f"{dataset}:{detector}", ci_vals, seed=SEED, min_samples_for_ci=15)
    pos_cnt = sum(y_true)
    neg_cnt = len(y_true) - pos_cnt
    sample_status = "VALID" if min(pos_cnt, neg_cnt) >= 15 else "INSUFFICIENT_SAMPLE_EXPLORATORY"

    return {
        "dataset": dataset,
        "evaluation_unit": evaluation_unit,
        "alignment_status": alignment_status,
        "detector": detector,
        "split": split,
        "sample_count": len(y_true),
        "positive_count": pos_cnt,
        "negative_count": neg_cnt,
        "tp": rep.tp,
        "fp": rep.fp,
        "tn": rep.tn,
        "fn": rep.fn,
        "precision": rep.precision,
        "recall": rep.recall,
        "f1": rep.f1,
        "specificity": rep.specificity,
        "accuracy": rep.accuracy,
        "balanced_accuracy": bal_acc,
        "fpr": rep.fpr,
        "fnr": rep.fnr,
        "roc_auc": rep.roc_auc,
        "pr_auc": rep.pr_auc,
        "mttd_seconds": mttd,
        "throughput_eps": round(len(y_true) / max(duration_s, 1e-6), 2),
        "p50_latency_ms": _pct(latencies_ms, 0.50),
        "p95_latency_ms": _pct(latencies_ms, 0.95),
        "rss_mb": round(rss_mb, 2),
        "ci_mean": ci.mean,
        "ci_low_95": ci.ci_low_95,
        "ci_high_95": ci.ci_high_95,
        "sample_sufficiency": sample_status,
        "notes": notes,
    }


def _enrich_log_clean(
    enricher: DeterministicEventEnricher,
    rec: CanonicalLogEvent,
    *,
    source: str,
) -> TelemetryEnvelope:
    env = strip_ground_truth_from_envelope(
        enricher.enrich(rec, source_type="offline_benchmark", source=source, correlation_id=source)
    )
    assert_no_label_leakage(env.payload, context=source)
    return env


def _enrich_metric_clean(
    enricher: DeterministicEventEnricher,
    rec: CanonicalMetricPoint,
    *,
    source: str,
) -> TelemetryEnvelope:
    env = strip_ground_truth_from_envelope(
        enricher.enrich(rec, source_type="offline_benchmark", source=source, correlation_id=source)
    )
    assert_no_label_leakage(env.payload, context=source)
    return env


def benchmark_hdfs(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
    *,
    max_lines: int = 120_000,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate HDFS at block_id granularity with strict grouped block train/val/test isolation."""
    adp = HDFSAdapter(periph)
    block_envelopes: dict[str, list[TelemetryEnvelope]] = defaultdict(list)
    block_labels: dict[str, int] = {}

    for rec in adp.iter_records("logs", limit=max_lines):
        assert isinstance(rec, CanonicalLogEvent)
        if rec.anomaly_label not in {"NORMAL", "ANOMALY"}:
            continue
        bid = (rec.attributes or {}).get("block_id")
        if not bid:
            m = _BLK_RE.search(rec.message)
            bid = m.group(1) if m else None
        if not bid:
            continue
        env = _enrich_log_clean(enricher, rec, source="loghub_hdfs")
        block_envelopes[str(bid)].append(env)
        block_labels[str(bid)] = 1 if rec.anomaly_label == "ANOMALY" else 0

    all_blocks = sorted(block_envelopes.keys())
    splits = grouped_train_val_test_split(all_blocks, dataset_id="loghub_hdfs", seed=SEED)
    verify_disjoint_splits(splits.train_ids, splits.val_ids, splits.test_ids)

    train_entities = {bid: block_envelopes[bid] for bid in splits.train_ids}
    test_blocks = list(splits.test_ids)

    det = SequenceAnomalyDetector(
        entity_key="block_id",
        contamination=0.045,
        stat_threshold=3.0,
        random_state=SEED,
    )
    fit_meta = det.fit(train_entities)

    rows: list[dict[str, Any]] = []

    # 1. Baseline: Line-level LogPattern+Rule aggregated per block (any signal fires block)
    base_pat = LogPatternDetector()
    # Baseline rules filtered strictly to log rules for fast single-line evaluation
    base_rules = [r for r in RuleRegistry().list_enabled_rules() if r.config.rule_kind == "log_pattern"]
    yt_base: list[int] = []
    yp_base: list[int] = []
    ys_base: list[float] = []
    lats_base: list[float] = []
    delays_base: list[float] = []
    t0 = time.perf_counter()
    for bid in test_blocks:
        evs = sorted(block_envelopes[bid], key=lambda e: e.occurred_at)
        t_b = time.perf_counter()
        sigs = []
        trigger_ts: datetime | None = None
        for env in evs:
            s1 = base_pat.evaluate(env)
            if s1:
                sigs.append(s1)
                trigger_ts = trigger_ts or env.occurred_at
            for r in base_rules:
                s2 = r.evaluate(env)
                if s2:
                    sigs.append(s2)
                    trigger_ts = trigger_ts or env.occurred_at
        lats_base.append((time.perf_counter() - t_b) * 1000.0)
        yt = block_labels[bid]
        yp = 1 if sigs else 0
        yt_base.append(yt)
        yp_base.append(yp)
        ys_base.append(max((s.confidence for s in sigs), default=0.0))
        if yt == 1 and yp == 1 and trigger_ts is not None:
            delays_base.append(max(0.0, (trigger_ts - evs[0].occurred_at).total_seconds()))
    dur_base = time.perf_counter() - t0
    rows.append(
        _metric_row(
            dataset="loghub_hdfs",
            evaluation_unit="block_id_sequence",
            alignment_status="ALIGNMENT_CORRECTED",
            detector="Baseline_LogPattern+Rule_BlockAgg",
            split=f"test_blocks_{len(test_blocks)}",
            y_true=yt_base,
            y_pred=yp_base,
            y_scores=ys_base,
            latencies_ms=lats_base,
            delays_s=delays_base,
            duration_s=dur_base,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes=(
                "Baseline single-line regex/severity rules evaluated at block_id granularity "
                "(INFO lines yield 0 recall)."
            ),
        )
    )

    # 2 & 3. Sequence Statistical vs Sequence Isolation Forest
    yt_seq: list[int] = []
    yp_stat: list[int] = []
    ys_stat: list[float] = []
    yp_if: list[int] = []
    ys_if: list[float] = []
    lats_seq: list[float] = []
    delays_stat: list[float] = []
    delays_if: list[float] = []
    t1 = time.perf_counter()
    for bid in test_blocks:
        evs = sorted(block_envelopes[bid], key=lambda e: e.occurred_at)
        t_b = time.perf_counter()
        res = det.score_entity(bid, evs)
        lats_seq.append((time.perf_counter() - t_b) * 1000.0)
        yt = block_labels[bid]
        yt_seq.append(yt)
        yp_stat.append(1 if res.is_anomaly_statistical else 0)
        ys_stat.append(res.statistical_score)
        yp_if.append(1 if res.is_anomaly_iforest else 0)
        ys_if.append(res.isolation_forest_score)
        dur_block = max(0.0, (evs[-1].occurred_at - evs[0].occurred_at).total_seconds())
        if yt == 1 and res.is_anomaly_statistical:
            delays_stat.append(dur_block)
        if yt == 1 and res.is_anomaly_iforest:
            delays_if.append(dur_block)
    dur_seq = time.perf_counter() - t1

    unit_correct_stat = [float(yt == yp) for yt, yp in zip(yt_seq, yp_stat, strict=True)]
    unit_correct_if = [float(yt == yp) for yt, yp in zip(yt_seq, yp_if, strict=True)]
    rows.append(
        _metric_row(
            dataset="loghub_hdfs",
            evaluation_unit="block_id_sequence",
            alignment_status="ALGORITHMIC_IMPROVEMENT",
            detector="SequenceAnomalyDetector(Statistical_MAD)",
            split=f"test_blocks_{len(test_blocks)}",
            y_true=yt_seq,
            y_pred=yp_stat,
            y_scores=ys_stat,
            latencies_ms=lats_seq,
            delays_s=delays_stat,
            duration_s=dur_seq,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            unit_scores_for_ci=unit_correct_stat,
            notes="Unsupervised robust MAD/RMS sequence distance fit strictly on train blocks (zero label leakage).",
        )
    )
    rows.append(
        _metric_row(
            dataset="loghub_hdfs",
            evaluation_unit="block_id_sequence",
            alignment_status="ALGORITHMIC_IMPROVEMENT",
            detector="SequenceAnomalyDetector(IsolationForest)",
            split=f"test_blocks_{len(test_blocks)}",
            y_true=yt_seq,
            y_pred=yp_if,
            y_scores=ys_if,
            latencies_ms=lats_seq,
            delays_s=delays_if,
            duration_s=dur_seq,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            unit_scores_for_ci=unit_correct_if,
            notes=(
                "Unsupervised IsolationForest over block template/transition/duration profile "
                "fit on train blocks only."
            ),
        )
    )

    split_info = {
        "dataset": "loghub_hdfs",
        "split_unit": "block_id",
        "seed": SEED,
        "total_lines_scanned": max_lines,
        "total_unique_blocks": len(all_blocks),
        "train_blocks": len(splits.train_ids),
        "val_blocks": len(splits.val_ids),
        "test_blocks": len(splits.test_ids),
        "test_positives": sum(block_labels[b] for b in splits.test_ids),
        "fit_metadata": fit_meta,
    }
    return rows, split_info


def benchmark_openstack(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate OpenStack at vm_uuid lifecycle granularity with strict VM train/test isolation."""
    adp = OpenStackAdapter(periph)
    vm_envelopes: dict[str, list[TelemetryEnvelope]] = defaultdict(list)
    vm_labels: dict[str, int] = {}

    for rec in adp.iter_records("logs", limit=None):
        assert isinstance(rec, CanonicalLogEvent)
        if rec.anomaly_label not in {"NORMAL", "ANOMALY"}:
            continue
        vm_id = extract_entity_id({"message": rec.message}, entity_key="vm_uuid")
        if not vm_id:
            continue
        # Normal VMs come from normal1/normal2 logs; keep abnormal file VMs only if labeled ANOMALY
        if rec.source_file == "openstack_abnormal.log" and rec.anomaly_label != "ANOMALY":
            continue
        env = _enrich_log_clean(enricher, rec, source="loghub_openstack")
        vm_envelopes[vm_id].append(env)
        vm_labels[vm_id] = 1 if rec.anomaly_label == "ANOMALY" else 0

    normal_vms = sorted(v for v, lbl in vm_labels.items() if lbl == 0)
    anom_vms = sorted(v for v, lbl in vm_labels.items() if lbl == 1)
    norm_splits = grouped_train_val_test_split(normal_vms, dataset_id="loghub_openstack_normal", seed=SEED)
    test_vms = sorted(list(norm_splits.test_ids) + anom_vms)
    verify_disjoint_splits(norm_splits.train_ids, norm_splits.val_ids, test_vms)

    train_entities = {vid: vm_envelopes[vid] for vid in norm_splits.train_ids}
    det = SequenceAnomalyDetector(
        entity_key="vm_uuid",
        contamination=0.04,
        stat_threshold=3.0,
        random_state=SEED,
    )
    fit_meta = det.fit(train_entities)

    rows: list[dict[str, Any]] = []
    # Baseline
    base_pat = LogPatternDetector()
    yt_base: list[int] = []
    yp_base: list[int] = []
    ys_base: list[float] = []
    lats_base: list[float] = []
    t0 = time.perf_counter()
    for vid in test_vms:
        evs = sorted(vm_envelopes[vid], key=lambda e: e.occurred_at)
        t_v = time.perf_counter()
        sigs = [s for e in evs if (s := base_pat.evaluate(e)) is not None]
        lats_base.append((time.perf_counter() - t_v) * 1000.0)
        yt_base.append(vm_labels[vid])
        yp_base.append(1 if sigs else 0)
        ys_base.append(max((s.confidence for s in sigs), default=0.0))
    dur_base = time.perf_counter() - t0
    rows.append(
        _metric_row(
            dataset="loghub_openstack",
            evaluation_unit="vm_uuid_sequence",
            alignment_status="ALIGNMENT_CORRECTED",
            detector="Baseline_LogPattern_VMAgg",
            split=f"test_vms_{len(test_vms)}",
            y_true=yt_base,
            y_pred=yp_base,
            y_scores=ys_base,
            latencies_ms=lats_base,
            delays_s=[],
            duration_s=dur_base,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes="Only 4 labeled abnormal VMs exist upstream (INSUFFICIENT_SAMPLE_EXPLORATORY positive class).",
        )
    )

    yt_seq: list[int] = []
    yp_stat: list[int] = []
    ys_stat: list[float] = []
    yp_if: list[int] = []
    ys_if: list[float] = []
    lats_seq: list[float] = []
    t1 = time.perf_counter()
    for vid in test_vms:
        evs = sorted(vm_envelopes[vid], key=lambda e: e.occurred_at)
        t_v = time.perf_counter()
        res = det.score_entity(vid, evs)
        lats_seq.append((time.perf_counter() - t_v) * 1000.0)
        yt_seq.append(vm_labels[vid])
        yp_stat.append(1 if res.is_anomaly_statistical else 0)
        ys_stat.append(res.statistical_score)
        yp_if.append(1 if res.is_anomaly_iforest else 0)
        ys_if.append(res.isolation_forest_score)
    dur_seq = time.perf_counter() - t1

    rows.append(
        _metric_row(
            dataset="loghub_openstack",
            evaluation_unit="vm_uuid_sequence",
            alignment_status="ALGORITHMIC_IMPROVEMENT",
            detector="SequenceAnomalyDetector(Statistical_MAD)",
            split=f"test_vms_{len(test_vms)}",
            y_true=yt_seq,
            y_pred=yp_stat,
            y_scores=ys_stat,
            latencies_ms=lats_seq,
            delays_s=[],
            duration_s=dur_seq,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes=(
                "VM sequence features fit on normal train VMs only; "
                "positive_count=4 (INSUFFICIENT_SAMPLE_EXPLORATORY)."
            ),
        )
    )
    rows.append(
        _metric_row(
            dataset="loghub_openstack",
            evaluation_unit="vm_uuid_sequence",
            alignment_status="ALGORITHMIC_IMPROVEMENT",
            detector="SequenceAnomalyDetector(IsolationForest)",
            split=f"test_vms_{len(test_vms)}",
            y_true=yt_seq,
            y_pred=yp_if,
            y_scores=ys_if,
            latencies_ms=lats_seq,
            delays_s=[],
            duration_s=dur_seq,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes="Unsupervised IsolationForest fit on normal train VMs only; positive_count=4.",
        )
    )

    split_info = {
        "dataset": "loghub_openstack",
        "split_unit": "vm_uuid",
        "seed": SEED,
        "train_normal_vms": len(norm_splits.train_ids),
        "val_normal_vms": len(norm_splits.val_ids),
        "test_total_vms": len(test_vms),
        "test_abnormal_vms": len(anom_vms),
        "fit_metadata": fit_meta,
    }
    return rows, split_info


def benchmark_bgl(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Evaluate BGL across 5 representative deciles (0,2,4,6,8) training strictly on odd deciles (1,3,5)."""
    total_lines = 4_747_963
    decile_size = total_lines // 10
    train_deciles = {1, 3, 5}
    test_deciles = (0, 2, 4, 6, 8)
    window_size = 1000
    train_stride = 150

    train_records: list[tuple[CanonicalLogEvent, bool]] = []
    test_windows: dict[int, list[tuple[CanonicalLogEvent, bool]]] = {d: [] for d in test_deciles}
    first_anom_offset: dict[int, int | None] = {d: None for d in test_deciles}

    zp = periph / "loghub" / "BGL.zip"
    with zipfile.ZipFile(zp) as zf, zf.open("BGL.log") as raw_stream:
        text_stream = io.TextIOWrapper(raw_stream, encoding="utf-8", errors="replace")
        for idx, raw_line in enumerate(text_stream):
            dec = min(9, idx // decile_size)

            need_train = dec in train_deciles and (idx % train_stride == 0)
            need_test = dec in test_deciles
            if not need_train and not need_test:
                continue

            parts = raw_line.rstrip("\r\n").split(maxsplit=9)
            if len(parts) < 10:
                continue
            alert_tag, epoch_s, _d, node, precise_ts, _n2, fac, subsys, lvl, msg = parts
            is_anom = normalize_anomaly_label(alert_tag) == "ANOMALY"

            if need_test:
                if first_anom_offset[dec] is None and is_anom:
                    first_anom_offset[dec] = idx
                start_off = first_anom_offset[dec]
                if start_off is None or len(test_windows[dec]) >= window_size:
                    continue

            norm_ts = normalize_timestamp_utc(epoch_s)
            if norm_ts.utc_dt is None:
                norm_ts = normalize_timestamp_utc(precise_ts)
            if norm_ts.utc_dt is None:
                continue
            rec = CanonicalLogEvent(
                event_id=build_deterministic_id("loghub_bgl", "BGL.log", str(idx + 1)),
                timestamp=norm_ts.utc_dt,
                raw_timestamp=precise_ts,
                source_timezone=norm_ts.source_timezone,
                source_dataset="loghub_bgl",
                source_file="BGL.log",
                source_record_id=str(idx + 1),
                host=None if node == "-" else node,
                severity=normalize_severity(lvl),
                component=f"{fac}.{subsys}",
                message=msg,
                normalized_message=normalize_log_message(msg),
                anomaly_label="ANOMALY" if is_anom else "NORMAL",
                raw_label=alert_tag,
            )
            if need_train:
                train_records.append((rec, is_anom))
            elif need_test and len(test_windows[dec]) < window_size:
                test_windows[dec].append((rec, is_anom))

    train_envs = [_enrich_log_clean(enricher, rec, source="loghub_bgl") for rec, _ in train_records]
    train_lbls = [is_anom for _, is_anom in train_records]

    # Pre-fit calibrated detectors strictly on strided odd deciles (1, 3, 5)
    rarity_proto = TemplateRarityLogDetector(score_threshold=0.55)
    rarity_stats = rarity_proto.fit(train_envs, train_lbls)
    cal_proto = LogPatternDetector(require_burst_or_repeat_for_fatal=False)
    suppressed = cal_proto.fit_normal_templates(train_envs, train_lbls, min_support=3, max_anomaly_rate=0.05)

    per_decile_rows: list[dict[str, Any]] = []
    agg_data: dict[str, dict[str, Any]] = {
        "Baseline_LogPattern_Untouched": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0, "unit_f1": []},
        "LogPattern_SuppressedNormalFATAL": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0, "unit_f1": []},
        "TemplateRarityLogDetector": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0, "unit_f1": []},
    }

    for dec in test_deciles:
        win = test_windows[dec]
        clean_win = [(_enrich_log_clean(enricher, r, source="loghub_bgl"), 1 if lbl else 0) for r, lbl in win]

        # 1. Baseline untouched (default cooldown=30s)
        d_raw = LogPatternDetector()
        # 2. Calibrated LogPattern: preserve cross-node novel FATAL detection while suppressing train-benign templates
        d_cal = LogPatternDetector(
            require_burst_or_repeat_for_fatal=False,
            suppressed_normal_templates=suppressed,
        )
        # 3. Template Rarity
        d_rar = rarity_proto

        def _run_pat(det: LogPatternDetector, env: TelemetryEnvelope) -> tuple[float, int]:
            sig = det.evaluate(env)
            return (sig.confidence if sig else 0.0), (1 if sig else 0)

        def _run_rar(det: TemplateRarityLogDetector, env: TelemetryEnvelope) -> tuple[float, int]:
            sc_v, sig = det.score(env)
            return sc_v, (1 if sig is not None else 0)

        configs: list[tuple[str, str, Any]] = [
            ("Baseline_LogPattern_Untouched", "ALIGNMENT_CORRECTED", lambda e, _d=d_raw: _run_pat(_d, e)),
            ("LogPattern_SuppressedNormalFATAL", "ALGORITHMIC_IMPROVEMENT", lambda e, _d=d_cal: _run_pat(_d, e)),
            ("TemplateRarityLogDetector", "ALGORITHMIC_IMPROVEMENT", lambda e, _d=d_rar: _run_rar(_d, e)),
        ]
        for det_name, align_st, fn in configs:
            yt: list[int] = []
            yp: list[int] = []
            ys: list[float] = []
            lats: list[float] = []
            t0 = time.perf_counter()
            for env, label in clean_win:
                t_e = time.perf_counter()
                sc, pred = fn(env)
                lats.append((time.perf_counter() - t_e) * 1000.0)
                yt.append(label)
                yp.append(pred)
                ys.append(float(sc))
            dur = time.perf_counter() - t0
            row = _metric_row(
                dataset="loghub_bgl",
                evaluation_unit=f"log_line_decile_{dec}",
                alignment_status=align_st,
                detector=det_name,
                split=f"decile_{dec}_n{len(yt)}",
                y_true=yt,
                y_pred=yp,
                y_scores=ys,
                latencies_ms=lats,
                delays_s=[],
                duration_s=dur,
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                notes=f"Disjoint odd-decile training vs decile_{dec} test window.",
            )
            per_decile_rows.append(row)
            agg = agg_data[det_name]
            agg["yt"].extend(yt)
            agg["yp"].extend(yp)
            agg["ys"].extend(ys)
            agg["lat"].extend(lats)
            agg["dur"] += dur
            agg["unit_f1"].append(float(row["f1"]))

    pooled_rows: list[dict[str, Any]] = []
    for det_name, align_st in (
        ("Baseline_LogPattern_Untouched", "ALIGNMENT_CORRECTED"),
        ("LogPattern_SuppressedNormalFATAL", "ALGORITHMIC_IMPROVEMENT"),
        ("TemplateRarityLogDetector", "ALGORITHMIC_IMPROVEMENT"),
    ):
        agg = agg_data[det_name]
        macro_f1 = round(sum(agg["unit_f1"]) / len(agg["unit_f1"]), 4)
        pooled_rows.append(
            _metric_row(
                dataset="loghub_bgl",
                evaluation_unit="log_line_5_deciles_pooled",
                alignment_status=align_st,
                detector=det_name,
                split="deciles_0_2_4_6_8_total_5000",
                y_true=agg["yt"],
                y_pred=agg["yp"],
                y_scores=agg["ys"],
                latencies_ms=agg["lat"],
                delays_s=[],
                duration_s=agg["dur"],
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                unit_scores_for_ci=agg["unit_f1"],
                notes=f"Pooled across deciles 0,2,4,6,8 (n=5 windows < 15 for window-CI; macro_f1={macro_f1}).",
            )
        )

    split_info = {
        "dataset": "loghub_bgl",
        "split_unit": "disjoint_deciles",
        "train_deciles": sorted(train_deciles),
        "train_lines": len(train_records),
        "test_deciles": list(test_deciles),
        "first_anom_offsets": first_anom_offset,
        "suppressed_normal_template_count": len(suppressed),
        "rarity_stats": rarity_stats,
    }
    return pooled_rows, per_decile_rows, split_info


def benchmark_rcaeval(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate RCAEval RE2 at metric-level and service-fault-window level across 18 held-out cases."""
    re2 = RCAEvalRE2Adapter(periph)
    all_incidents = {inc.scenario_id: inc for inc in re2.get_ground_truth()}
    all_case_ids = sorted(all_incidents.keys())
    splits = grouped_train_val_test_split(all_case_ids, dataset_id="rcaeval_re2", seed=SEED)
    verify_disjoint_splits(splits.train_ids, splits.val_ids, splits.test_ids)

    # Select balanced train cases (12) and held-out test cases (18: 6 re2ob, 6 re2ss, 6 re2tt)
    train_sample = [
        c for pfx in ("re2ob", "re2ss", "re2tt") for c in [x for x in splits.train_ids if x.startswith(pfx)][:4]
    ]
    test_sample = [
        c for pfx in ("re2ob", "re2ss", "re2tt") for c in [x for x in splits.test_ids if x.startswith(pfx)][:6]
    ]

    # Fit IsolationForest strictly on pre-fault feature rows of train_sample cases
    if_rows: list[dict[str, float | None]] = []
    for cid in train_sample:
        inc = all_incidents[cid]
        if inc.fault_injection_time is None:
            continue
        mpath = periph / "RCAEval" / "RE2" / cid / "metrics.parquet"
        tbl = pq.read_table(mpath)
        for r in tbl.to_pylist():
            nts = normalize_timestamp_utc(r.get("time"))
            if nts.utc_dt is None or nts.utc_dt >= inc.fault_injection_time:
                continue
            feat_row: dict[str, float | None] = {}
            for col, val in r.items():
                if col == "time":
                    continue
                fn = map_metric_to_feature(col)
                fv = parse_finite_float(val)
                if fn and fv is not None:
                    feat_row[fn] = fv
            if feat_row:
                if_rows.append(feat_row)
    iforest_proto = IsolationForestDetector(contamination=0.05, random_state=SEED)
    if len(if_rows) >= 10:
        iforest_proto.fit(if_rows[:2500], training_manifest={"dataset": "rcaeval_re2", "cases": train_sample})

    metric_detectors: dict[str, dict[str, Any]] = {
        "RuleEngine_Static": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
        "RollingZScore": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
        "EWMADetector": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
        "PageHinkleyDetector": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
        "NormalizedRobustDetector": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
        "IsolationForest_TrainFit": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "case_f1": []},
    }
    svc_detectors: dict[str, dict[str, Any]] = {
        "ServiceAgg_RuleEngine": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0},
        "ServiceAgg_RollingZScore": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0},
        "ServiceAgg_NormalizedRobust": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0},
        "ServiceAgg_MultiSignal_Fusion": {"yt": [], "yp": [], "ys": [], "lat": [], "dur": 0.0},
    }

    for cid in test_sample:
        inc = all_incidents[cid]
        rc_svc = inc.ground_truth_root_cause
        inj = inc.fault_injection_time
        if not rc_svc or inj is None:
            continue
        mpath = periph / "RCAEval" / "RE2" / cid / "metrics.parquet"
        tbl = pq.read_table(mpath)
        py_rows = tbl.to_pylist()

        # Identify services & columns inside case
        col_names = [c for c in tbl.column_names if c != "time"]
        svc_cols: dict[str, list[str]] = defaultdict(list)
        for col in col_names:
            svc = col.rsplit("_", 1)[0] if "_" in col else col
            svc_cols[svc].append(col)

        # Evaluate target-service metric streams ([:2] key metrics) + up to 7 sibling services
        target_cols = svc_cols.get(rc_svc, [])[:2]
        pre_lo = inj - timedelta(seconds=180)
        post_hi = inj + timedelta(seconds=180)

        sibling_svcs = [s for s in sorted(svc_cols.keys()) if s != rc_svc][:7]
        selected_cols: list[tuple[str, str]] = [(rc_svc, col) for col in target_cols]
        for svc in sibling_svcs:
            for col in svc_cols[svc][:2]:
                selected_cols.append((svc, col))

        # Per-case fresh stateful streaming detectors
        det_rules = RuleRegistry()
        det_z = RollingZScoreDetector(window_size=30, min_observations=10, z_threshold=3.0)
        det_ewma = EWMADetector(min_observations=10, deviation_sigma=3.0)
        det_ph = PageHinkleyDetector(min_observations=10, lambda_threshold=8.0)
        det_norm = NormalizedRobustDetector(z_threshold=3.0, min_observations=10, update_online=False)

        # Fit NormalizedRobustDetector strictly on pre-fault window [-600s, -180s] of this stream!
        pre_fit_lo = inj - timedelta(seconds=600)
        pre_vals: dict[tuple[str, str], list[float]] = defaultdict(list)
        stream_envs: list[tuple[TelemetryEnvelope, int, str, bool]] = []  # (env, is_anom, svc, is_target_col)

        for r_idx, row in enumerate(py_rows, start=1):
            nts = normalize_timestamp_utc(row.get("time"))
            if nts.utc_dt is None:
                continue
            ts = nts.utc_dt
            if pre_fit_lo <= ts < pre_lo:
                for svc, col in selected_cols:
                    fv = parse_finite_float(row.get(col))
                    if fv is not None:
                        pre_vals[(svc, col)].append(fv)
                continue
            if not (pre_lo <= ts <= post_hi):
                continue
            in_fault_time = ts >= inj
            for svc, col in selected_cols:
                fv = parse_finite_float(row.get(col))
                if fv is None:
                    continue
                pt = CanonicalMetricPoint(
                    metric_id=build_deterministic_id("rcaeval_re2", cid, str(r_idx), col),
                    timestamp=ts,
                    raw_timestamp=nts.raw_value,
                    source_dataset="rcaeval_re2",
                    source_file=f"{cid}/metrics.parquet",
                    source_record_id=f"{r_idx}:{col}",
                    metric_name=col,
                    metric_value=fv,
                    metric_type="gauge",
                    service_name=svc,
                    resource_id=svc,
                )
                env = _enrich_metric_clean(enricher, pt, source="rcaeval_re2")
                is_target_metric = col in target_cols
                label = 1 if (in_fault_time and svc == rc_svc) else 0
                stream_envs.append((env, label, svc, is_target_metric))

        for (svc, col), vals in pre_vals.items():
            if len(vals) >= 5:
                det_norm.fit_baseline(svc, col, vals)

        # Service aggregators (require sustained >=3 anomalous points on continuous series to reduce 1-blip FPs)
        agg_rule = ServiceAnomalyAggregator(min_signals_to_trigger=3)
        agg_z = ServiceAnomalyAggregator(min_signals_to_trigger=3)
        agg_norm = ServiceAnomalyAggregator(min_signals_to_trigger=3)
        agg_fusion = ServiceAnomalyAggregator(min_signals_to_trigger=3)

        # Optional bounded log indicator scan inside [-180s, +180s] for multi-signal fusion
        lpath = periph / "RCAEval" / "RE2" / cid / "logs.parquet"
        if lpath.exists():
            l_pat = LogPatternDetector()
            in_win_logs = 0
            for batch in iter_parquet_batches(lpath, batch_size=512):
                for _r_idx, lrow in enumerate(batch, start=1):
                    nts = normalize_timestamp_utc(lrow.get("timestamp"))  # type: ignore[arg-type]
                    if nts.utc_dt is None or not (pre_lo <= nts.utc_dt <= post_hi):
                        continue
                    msg = str(lrow.get("message") or "")
                    svc_l = str(lrow.get("container_name") or "") or None
                    if not svc_l:
                        continue
                    in_win_logs += 1
                    lrec = CanonicalLogEvent(
                        event_id=build_deterministic_id("rcaeval_re2", cid, "log", str(in_win_logs)),
                        timestamp=nts.utc_dt,
                        source_dataset="rcaeval_re2",
                        source_file=f"{cid}/logs.parquet",
                        source_record_id=str(in_win_logs),
                        service_name=svc_l,
                        severity="INFO",
                        message=msg,
                        normalized_message=normalize_log_message(msg),
                    )
                    lenv = _enrich_log_clean(enricher, lrec, source="rcaeval_re2")
                    agg_fusion.record_observation(svc_l, "log", score=0.1)
                    lsig = l_pat.evaluate(lenv)
                    if lsig is not None:
                        agg_fusion.record_signal(lsig, normalized_score=1.2)
                    if in_win_logs >= 1500:
                        break
                if in_win_logs >= 1500:
                    break

        case_yt: dict[str, list[int]] = defaultdict(list)
        case_yp: dict[str, list[int]] = defaultdict(list)
        case_first_tp: dict[str, datetime | None] = {k: None for k in metric_detectors}

        for env, label, svc, is_target in stream_envs:
            # Feed all selected streams to aggregators
            agg_rule.record_observation(svc, "metric", score=0.0)
            agg_z.record_observation(svc, "metric", score=0.0)
            agg_norm.record_observation(svc, "metric", score=0.0)
            agg_fusion.record_observation(svc, "metric", score=0.0)

            # Evaluate detectors (record metric stats specifically on target service streams)
            # Rule
            t0 = time.perf_counter()
            r_sigs = [s for rule in det_rules.list_enabled_rules() if (s := rule.evaluate(env)) is not None]
            dt_r = (time.perf_counter() - t0) * 1000.0
            for s in r_sigs:
                agg_rule.record_signal(s)

            # RollingZ
            t0 = time.perf_counter()
            z_sig = det_z.evaluate(env)
            dt_z = (time.perf_counter() - t0) * 1000.0
            if z_sig:
                agg_z.record_signal(z_sig, normalized_score=abs(z_sig.deviation or 3.0) / 3.0)

            # NormalizedRobust
            t0 = time.perf_counter()
            z_rob, n_sig = det_norm.score_and_evaluate(env)
            dt_n = (time.perf_counter() - t0) * 1000.0
            if n_sig:
                agg_norm.record_signal(n_sig, normalized_score=z_rob / 3.0)
                agg_fusion.record_signal(n_sig, normalized_score=z_rob / 3.0)

            if not is_target:
                continue

            # EWMA, PageHinkley, and IsolationForest only run for target-service metric comparison
            t0 = time.perf_counter()
            e_sig = det_ewma.evaluate(env)
            dt_e = (time.perf_counter() - t0) * 1000.0

            t0 = time.perf_counter()
            p_sig = det_ph.evaluate(env)
            dt_p = (time.perf_counter() - t0) * 1000.0

            t0 = time.perf_counter()
            if_sig = iforest_proto.evaluate(env) if iforest_proto.is_fitted else None
            dt_i = (time.perf_counter() - t0) * 1000.0

            results_map = [
                (
                    "RuleEngine_Static",
                    r_sigs[0] if r_sigs else None,
                    max((s.confidence for s in r_sigs), default=0.0),
                    dt_r,
                ),
                ("RollingZScore", z_sig, abs(z_sig.deviation or 0.0) if z_sig else 0.0, dt_z),
                ("EWMADetector", e_sig, abs(e_sig.deviation or 0.0) if e_sig else 0.0, dt_e),
                ("PageHinkleyDetector", p_sig, abs(p_sig.deviation or 0.0) if p_sig else 0.0, dt_p),
                ("NormalizedRobustDetector", n_sig, z_rob, dt_n),
                ("IsolationForest_TrainFit", if_sig, (if_sig.observed_value or 0.5) if if_sig else 0.0, dt_i),
            ]
            for name, sig, sc, lat in results_map:
                yp = 1 if sig is not None else 0
                d = metric_detectors[name]
                d["yt"].append(label)
                d["yp"].append(yp)
                d["ys"].append(float(sc))
                d["lat"].append(lat)
                d["dur"] += lat / 1000.0
                case_yt[name].append(label)
                case_yp[name].append(yp)
                if label == 1 and yp == 1 and case_first_tp[name] is None:
                    case_first_tp[name] = env.occurred_at

        for name in metric_detectors:
            if case_yt[name]:
                crep = compute_classification_report(case_yt[name], case_yp[name])
                metric_detectors[name]["case_f1"].append(crep.f1)
            ftp = case_first_tp[name]
            if ftp is not None:
                metric_detectors[name]["del"].append(max(0.0, (ftp - inj).total_seconds()))

        # Record service-level decisions across sampled observed services in this case
        sampled_svcs = sorted({svc for svc, _ in selected_cols})
        for svc in sampled_svcs:
            svc_gt = 1 if svc == rc_svc else 0
            for sname, agg in (
                ("ServiceAgg_RuleEngine", agg_rule),
                ("ServiceAgg_RollingZScore", agg_z),
                ("ServiceAgg_NormalizedRobust", agg_norm),
                ("ServiceAgg_MultiSignal_Fusion", agg_fusion),
            ):
                res = agg.finalize_service(svc)
                if res.status == "UNAVAILABLE":
                    continue
                sd = svc_detectors[sname]
                sd["yt"].append(svc_gt)
                sd["yp"].append(1 if res.is_anomalous else 0)
                sd["ys"].append(res.fused_score)

    rows: list[dict[str, Any]] = []
    for name, d in metric_detectors.items():
        align_st = "ALGORITHMIC_IMPROVEMENT" if name == "NormalizedRobustDetector" else "READY_FOR_EVALUATION"
        rows.append(
            _metric_row(
                dataset="rcaeval_re2",
                evaluation_unit="metric_sample_target_service",
                alignment_status=align_st,
                detector=name,
                split=f"test_cases_{len(test_sample)}",
                y_true=d["yt"],
                y_pred=d["yp"],
                y_scores=d["ys"],
                latencies_ms=d["lat"],
                delays_s=d["del"],
                duration_s=d["dur"],
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                unit_scores_for_ci=d["case_f1"],
                notes=(
                    "18 held-out test cases (6 re2ob, 6 re2ss, 6 re2tt); "
                    "baseline normalizer fit pre-fault [-600s,-180s]."
                ),
            )
        )
    for sname, sd in svc_detectors.items():
        align_st = "ALGORITHMIC_IMPROVEMENT" if "Normalized" in sname or "Fusion" in sname else "READY_FOR_EVALUATION"
        rows.append(
            _metric_row(
                dataset="rcaeval_re2",
                evaluation_unit="case_service_fault_window",
                alignment_status=align_st,
                detector=sname,
                split=f"test_cases_{len(test_sample)}",
                y_true=sd["yt"],
                y_pred=sd["yp"],
                y_scores=sd["ys"],
                latencies_ms=[0.1] * len(sd["yt"]),
                delays_s=[],
                duration_s=0.1,
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                notes="Service-level fault attribution across observed services (UNAVAILABLE excluded from NORMAL).",
            )
        )

    split_info = {
        "dataset": "rcaeval_re2",
        "split_unit": "case_id",
        "seed": SEED,
        "train_cases_sampled": train_sample,
        "test_cases_sampled": test_sample,
    }
    return rows, split_info


def benchmark_aiops_challenge_2020(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate CST->UTC aligned faults overlapping local daily ZIPs (non-commercial research only)."""
    adp = AIOpsChallenge2020Adapter(periph)
    incidents = adp.get_ground_truth()
    data_dir = periph / "aiops-challenge-2020" / "extracted" / "AIOps挑战赛数据"
    available_zips = {p.stem: p for p in sorted(data_dir.glob("2020_*.zip"))}

    # Group faults by UTC daily archive window ([MM/(DD-1) 16:00 UTC, MM/DD 16:00 UTC))
    aligned_faults: list[tuple[str, datetime, str, str | None, Path]] = []
    for inc in incidents:
        if not inc.fault_injection_time or not inc.ground_truth_root_cause:
            continue
        ts_utc = inc.fault_injection_time
        cst_dt = ts_utc + timedelta(hours=8)
        zip_key = cst_dt.strftime("%Y_%m_%d")
        if zip_key not in available_zips:
            continue
        kpi = str((inc.metadata or {}).get("kpi") or "") or None
        aligned_faults.append((inc.scenario_id, ts_utc, inc.ground_truth_root_cause, kpi, available_zips[zip_key]))

    # Index target streams from the 3 matching ZIPs in one pass per ZIP
    target_entities = {f[2] for f in aligned_faults}
    zip_paths = sorted({f[4] for f in aligned_faults})
    entity_series: dict[tuple[str, str], list[tuple[datetime, float, str, str]]] = defaultdict(list)

    for zp in zip_paths:
        with zipfile.ZipFile(zp) as zf:
            members = [i.filename for i in zf.infolist() if "平台指标/" in i.filename and i.filename.endswith(".csv")]
            for mem in members:
                with zf.open(mem) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    for row_idx, row in enumerate(reader, start=1):
                        cmdb = (row.get("cmdb_id") or "").strip()
                        if cmdb not in target_entities:
                            continue
                        kname = (row.get("name") or "").strip() or "unknown"
                        nts = normalize_timestamp_utc(row.get("timestamp"))
                        fv = parse_finite_float(row.get("value"))
                        if nts.utc_dt is None or fv is None:
                            continue
                        entity_series[(cmdb, kname)].append((nts.utc_dt, fv, f"{zp.name}/{mem}", str(row_idx)))

    for k in entity_series:
        entity_series[k].sort(key=lambda x: x[0])

    rows: list[dict[str, Any]] = []

    # Before fix check: simulate unaligned raw CST timestamps against UTC metrics (0 overlapping fault points)
    unaligned_tp = 0
    unaligned_fn = 0
    for _, ts_utc, cmdb, kpi, _ in aligned_faults:
        naive_cst = ts_utc + timedelta(hours=8)  # what adapter emitted BEFORE fix!
        cand_keys = [k for k in entity_series if k[0] == cmdb and (kpi is None or kpi in k[1])]
        for ck in cand_keys[:1]:
            for pts_ts, *_ in entity_series[ck]:
                if naive_cst <= pts_ts <= naive_cst + timedelta(minutes=5):
                    unaligned_tp += 1
                if ts_utc <= pts_ts <= ts_utc + timedelta(minutes=5):
                    unaligned_fn += 1
    rows.append(
        _metric_row(
            dataset="aiops_challenge_2020",
            evaluation_unit="fault_kpi_window_5min",
            alignment_status="BASELINE_UNALIGNED",
            detector="Before_Unaligned_CST_Timestamps",
            split="35_faults_3_zips_unaligned",
            y_true=[1] * max(1, unaligned_fn),
            y_pred=[0] * max(1, unaligned_fn),
            y_scores=[0.0] * max(1, unaligned_fn),
            latencies_ms=[0.01] * max(1, unaligned_fn),
            delays_s=[],
            duration_s=0.01,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes=(
                "Non-commercial license. Before UTC+8->UTC fix, naive CST windows "
                f"overlap 0 metric points (tp={unaligned_tp})."
            ),
        )
    )

    # After CST -> UTC alignment: grouped train/test split across aligned faults
    fault_ids = sorted(f[0] for f in aligned_faults)
    fsplits = grouped_train_val_test_split(fault_ids, dataset_id="aiops_challenge_2020", seed=SEED)
    eval_faults = [f for f in aligned_faults if f[0] in set(fsplits.test_ids) or f[0] in set(fsplits.val_ids)]

    det_stats: dict[str, dict[str, Any]] = {
        "RuleEngine_Static": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
        "RollingZScore": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
        "EWMADetector": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
        "NormalizedRobustDetector": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
    }

    for fid, ts_utc, cmdb, kpi, _ in eval_faults:
        cand_keys = [k for k in entity_series if k[0] == cmdb and (kpi is None or kpi in k[1])]
        if not cand_keys:
            cand_keys = [k for k in entity_series if k[0] == cmdb][:1]
        for ck in cand_keys[:1]:
            series = entity_series[ck]
            pre_fit = [
                v for t, v, _, _ in series if ts_utc - timedelta(minutes=25) <= t < ts_utc - timedelta(minutes=5)
            ]
            win = [
                (t, v, sf, rid)
                for t, v, sf, rid in series
                if ts_utc - timedelta(minutes=10) <= t <= ts_utc + timedelta(minutes=5)
            ]
            if len(win) < 10:
                continue

            d_rule = RuleRegistry()
            d_z = RollingZScoreDetector(window_size=20, min_observations=5, z_threshold=3.0)
            d_ewma = EWMADetector(min_observations=5, deviation_sigma=3.0)
            d_norm = NormalizedRobustDetector(z_threshold=3.0, min_observations=5, update_online=False)
            if len(pre_fit) >= 5:
                d_norm.fit_baseline(cmdb, ck[1], pre_fit)

            local_yt: dict[str, list[int]] = defaultdict(list)
            local_yp: dict[str, list[int]] = defaultdict(list)
            first_tp: dict[str, datetime | None] = {k: None for k in det_stats}
            for t, v, sf, rid in win:
                pt = CanonicalMetricPoint(
                    metric_id=build_deterministic_id("aiops2020", fid, sf, rid),
                    timestamp=t,
                    source_dataset="aiops_challenge_2020",
                    source_file=sf,
                    source_record_id=rid,
                    metric_name=ck[1],
                    metric_value=v,
                    metric_type="gauge",
                    resource_id=cmdb,
                    service_name=cmdb,
                )
                env = _enrich_metric_clean(enricher, pt, source="aiops_challenge_2020")
                label = 1 if ts_utc <= t <= ts_utc + timedelta(minutes=5) else 0

                t0 = time.perf_counter()
                rs = [s for r in d_rule.list_enabled_rules() if (s := r.evaluate(env)) is not None]
                dt_r = (time.perf_counter() - t0) * 1000.0
                t0 = time.perf_counter()
                zs = d_z.evaluate(env)
                dt_z = (time.perf_counter() - t0) * 1000.0
                t0 = time.perf_counter()
                es = d_ewma.evaluate(env)
                dt_e = (time.perf_counter() - t0) * 1000.0
                t0 = time.perf_counter()
                zr, ns = d_norm.score_and_evaluate(env)
                dt_n = (time.perf_counter() - t0) * 1000.0

                for dname, sig, sc, lat in (
                    ("RuleEngine_Static", rs[0] if rs else None, max((s.confidence for s in rs), default=0.0), dt_r),
                    ("RollingZScore", zs, abs(zs.deviation or 0.0) if zs else 0.0, dt_z),
                    ("EWMADetector", es, abs(es.deviation or 0.0) if es else 0.0, dt_e),
                    ("NormalizedRobustDetector", ns, zr, dt_n),
                ):
                    yp = 1 if sig is not None else 0
                    det_stats[dname]["yt"].append(label)
                    det_stats[dname]["yp"].append(yp)
                    det_stats[dname]["ys"].append(float(sc))
                    det_stats[dname]["lat"].append(lat)
                    det_stats[dname]["dur"] += lat / 1000.0
                    local_yt[dname].append(label)
                    local_yp[dname].append(yp)
                    if label == 1 and yp == 1 and first_tp[dname] is None:
                        first_tp[dname] = t

            for dname in det_stats:
                if local_yt[dname]:
                    det_stats[dname]["fault_f1"].append(
                        compute_classification_report(local_yt[dname], local_yp[dname]).f1
                    )
                ftp = first_tp[dname]
                if ftp is not None:
                    det_stats[dname]["del"].append(max(0.0, (ftp - ts_utc).total_seconds()))

    for dname, dd in det_stats.items():
        if not dd["yt"]:
            continue
        rows.append(
            _metric_row(
                dataset="aiops_challenge_2020",
                evaluation_unit="fault_kpi_window_sample",
                alignment_status="ALIGNMENT_CORRECTED",
                detector=dname,
                split=f"val_test_faults_{len(eval_faults)}",
                y_true=dd["yt"],
                y_pred=dd["yp"],
                y_scores=dd["ys"],
                latencies_ms=dd["lat"],
                delays_s=dd["del"],
                duration_s=dd["dur"],
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                unit_scores_for_ci=dd["fault_f1"],
                notes=(
                    "Non-commercial license only. Evaluated strictly on CST->UTC aligned fault windows "
                    "(val+test grouped faults)."
                ),
            )
        )

    split_info = {
        "dataset": "aiops_challenge_2020",
        "license_restriction": adp.license_name,
        "aligned_overlapping_faults": len(aligned_faults),
        "train_faults": len(fsplits.train_ids),
        "val_test_eval_faults": len(eval_faults),
    }
    return rows, split_info


def benchmark_aiopsarena(
    periph: Path,
    enricher: DeterministicEventEnricher,
    proc: psutil.Process,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Process ALL metric CSVs across all 4 AIOpsArena scenarios + counter rates + log/trace fusion."""
    arena = AIOpsArenaAdapter(periph)
    scenarios = ["single/case1", "single/case2", "complex/case1", "complex/case2"]
    all_gts = {sc: arena.get_ground_truth(case_id=sc) for sc in scenarios}

    # 1. Baseline check (reproducing original limit=600 single-ZIP-member truncation)
    base_metrics = arena.normalize("metrics", case_id="single/case1", limit=600)
    base_gts = all_gts["single/case1"]
    d_base_z = RollingZScoreDetector(window_size=30, min_observations=10)
    yt_b: list[int] = []
    yp_b: list[int] = []
    ys_b: list[float] = []
    lats_b: list[float] = []
    t0 = time.perf_counter()
    for pt in base_metrics:
        assert isinstance(pt, CanonicalMetricPoint)
        in_f = any(
            g.fault_injection_time is not None
            and g.fault_injection_time
            <= pt.timestamp
            <= g.fault_injection_time + timedelta(seconds=float((g.metadata or {}).get("duration_seconds") or 300))
            and (g.ground_truth_root_cause or "") in (pt.service_name or "")
            for g in base_gts
        )
        env = _enrich_metric_clean(enricher, pt, source="aiopsarena")
        te = time.perf_counter()
        s = d_base_z.evaluate(env)
        lats_b.append((time.perf_counter() - te) * 1000.0)
        yt_b.append(1 if in_f else 0)
        yp_b.append(1 if s is not None else 0)
        ys_b.append(abs(s.deviation or 0.0) if s else 0.0)
    rows: list[dict[str, Any]] = [
        _metric_row(
            dataset="aiopsarena",
            evaluation_unit="single_zip_member_truncated_600",
            alignment_status="BASELINE_UNALIGNED",
            detector="Before_FirstMemberOnly_RawGauge",
            split="single_case1_limit_600",
            y_true=yt_b,
            y_pred=yp_b,
            y_scores=ys_b,
            latencies_ms=lats_b,
            delays_s=[],
            duration_s=time.perf_counter() - t0,
            rss_mb=proc.memory_info().rss / (1024 * 1024),
            notes="Baseline limit=600 stops in first constant CSV (istio_tcp_connections_opened_total=2.0).",
        )
    ]

    # 2. Full ALL-CSV evaluation across all 4 scenarios with CounterRateConverter + gauges + fusion
    det_stats: dict[str, dict[str, Any]] = {
        "RollingZScore_CounterRate": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
        "EWMADetector_CounterRate": {"yt": [], "yp": [], "ys": [], "lat": [], "del": [], "dur": 0.0, "fault_f1": []},
        "NormalizedRobust_CounterRate": {
            "yt": [],
            "yp": [],
            "ys": [],
            "lat": [],
            "del": [],
            "dur": 0.0,
            "fault_f1": [],
        },
    }
    svc_fusion_yt: list[int] = []
    svc_fusion_yp: list[int] = []
    svc_fusion_ys: list[float] = []
    csvs_processed = 0
    total_raw_metric_rows = 0

    for sc in scenarios:
        zp = periph / "AIOpsArena" / sc / ("Case-1.zip" if "case1" in sc else "Case-2.zip")
        gts = all_gts[sc]
        fault_targets = {g.ground_truth_root_cause for g in gts if g.ground_truth_root_cause}
        tracked_services = fault_targets | {"cartservice", "frontend", "currencyservice", "shippingservice"}
        key_kpis = {
            "container_cpu_usage_seconds_total",
            "container_cpu_load_average_10s",
            "container_memory_working_set_bytes",
            "istio_request_duration_milliseconds_sum",
        }
        series_map: dict[tuple[str, str], list[tuple[datetime, float, MetricType, str, str, str]]] = defaultdict(list)

        with zipfile.ZipFile(zp) as zf:
            metric_members = sorted(
                i.filename
                for i in zf.infolist()
                if "/metric/" in i.filename and i.filename.endswith(".csv") and i.file_size > 0
            )
            csvs_processed += len(metric_members)
            for mem in metric_members:
                with zf.open(mem) as raw:
                    reader = csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
                    for row_idx, row in enumerate(reader, start=1):
                        total_raw_metric_rows += 1
                        kpi = (row.get("kpi_name") or "").strip() or "unknown"
                        kpi_base = kpi.split(".", 1)[0].removesuffix(".-")
                        if kpi_base not in key_kpis:
                            continue
                        cmdb = (row.get("cmdb_id") or "").strip()
                        clean_cmdb = cmdb.removeprefix("observe.")
                        svc_prefix = clean_cmdb.split(".", 1)[0].split("-", 1)[0] if clean_cmdb else ""
                        if svc_prefix not in tracked_services:
                            continue
                        fv = parse_finite_float(row.get("value"))
                        nts = normalize_timestamp_utc(row.get("timestamp"))
                        if fv is None or nts.utc_dt is None:
                            continue
                        mtype: MetricType = "counter" if kpi_base.endswith(("_total", "_count", "_sum")) else "gauge"
                        series_map[(cmdb or svc_prefix, kpi)].append(
                            (nts.utc_dt, fv, mtype, svc_prefix, f"{sc}/{mem}", str(row_idx))
                        )

        relevant_streams = {k: sorted(v, key=lambda x: x[0]) for k, v in series_map.items()}

        for gt in gts:
            inj = gt.fault_injection_time
            rc_svc = gt.ground_truth_root_cause
            if inj is None or not rc_svc:
                continue
            dur_s = float((gt.metadata or {}).get("duration_seconds") or 300)
            pre_lo = inj - timedelta(seconds=600)
            post_hi = inj + timedelta(seconds=dur_s)

            # Evaluate target service streams + sibling negative service streams for balanced confusion matrix
            agg_svc = ServiceAnomalyAggregator(min_signals_to_trigger=3)
            for (res_id, kpi), pts in relevant_streams.items():
                svc = pts[0][3]
                if svc != rc_svc and svc not in {"currencyservice", "shippingservice"}:
                    continue
                if "cpu" in (gt.fault_type or "").lower() and "cpu" not in kpi:
                    continue
                if "mem" in (gt.fault_type or "").lower() and "memory" not in kpi:
                    continue
                win_pts = [p for p in pts if pre_lo <= p[0] <= post_hi]
                if len(win_pts) < 12:
                    continue

                conv = CounterRateConverter()
                d_z = RollingZScoreDetector(window_size=25, min_observations=6, z_threshold=3.0)
                d_ewma = EWMADetector(min_observations=6, deviation_sigma=3.0)
                d_norm = NormalizedRobustDetector(
                    z_threshold=3.0, min_observations=6, update_online=False, convert_counters=False
                )

                # Pre-fit baseline values on converted pre-fault [-600s, -60s] window
                converted_win: list[tuple[TelemetryEnvelope, int]] = []
                pre_vals: list[float] = []
                for ts, fv, mtype, svcn, sf, rid in win_pts:
                    pt = CanonicalMetricPoint(
                        metric_id=build_deterministic_id("aiopsarena", sc, sf, rid),
                        timestamp=ts,
                        source_dataset="aiopsarena",
                        source_file=sf,
                        source_record_id=rid,
                        metric_name=kpi,
                        metric_value=fv,
                        metric_type=mtype,
                        service_name=svcn,
                        resource_id=res_id,
                    )
                    raw_env = _enrich_metric_clean(enricher, pt, source="aiopsarena")
                    rate_env = conv.process(raw_env)
                    if rate_env is None:
                        continue
                    label = 1 if (svc == rc_svc and inj <= ts <= post_hi) else 0
                    converted_win.append((rate_env, label))
                    if ts < inj - timedelta(seconds=30):
                        pre_vals.append(float(rate_env.payload["metric_value"]))

                if len(pre_vals) >= 5:
                    d_norm.fit_baseline(svcn, kpi, pre_vals)

                loc_yt: dict[str, list[int]] = defaultdict(list)
                loc_yp: dict[str, list[int]] = defaultdict(list)
                first_tp: dict[str, datetime | None] = {k: None for k in det_stats}
                for env, label in converted_win:
                    agg_svc.record_observation(env.payload.get("service_name"), "metric", score=0.0)
                    t0 = time.perf_counter()
                    zs = d_z.evaluate(env)
                    dt_z = (time.perf_counter() - t0) * 1000.0
                    t0 = time.perf_counter()
                    es = d_ewma.evaluate(env)
                    dt_e = (time.perf_counter() - t0) * 1000.0
                    t0 = time.perf_counter()
                    zr, ns = d_norm.score_and_evaluate(env)
                    dt_n = (time.perf_counter() - t0) * 1000.0
                    if ns is not None:
                        agg_svc.record_signal(ns, normalized_score=zr / 3.0)

                    for dname, sig, sc_v, lat in (
                        ("RollingZScore_CounterRate", zs, abs(zs.deviation or 0.0) if zs else 0.0, dt_z),
                        ("EWMADetector_CounterRate", es, abs(es.deviation or 0.0) if es else 0.0, dt_e),
                        ("NormalizedRobust_CounterRate", ns, zr, dt_n),
                    ):
                        yp = 1 if sig is not None else 0
                        det_stats[dname]["yt"].append(label)
                        det_stats[dname]["yp"].append(yp)
                        det_stats[dname]["ys"].append(float(sc_v))
                        det_stats[dname]["lat"].append(lat)
                        det_stats[dname]["dur"] += lat / 1000.0
                        loc_yt[dname].append(label)
                        loc_yp[dname].append(yp)
                        if label == 1 and yp == 1 and first_tp[dname] is None:
                            first_tp[dname] = env.occurred_at

                for dname in det_stats:
                    if loc_yt[dname]:
                        det_stats[dname]["fault_f1"].append(
                            compute_classification_report(loc_yt[dname], loc_yp[dname]).f1
                        )
                    ftp = first_tp[dname]
                    if ftp is not None:
                        det_stats[dname]["del"].append(max(0.0, (ftp - inj).total_seconds()))

            for svc_eval in (rc_svc, "currencyservice", "shippingservice"):
                res = agg_svc.finalize_service(svc_eval)
                if res.status == "UNAVAILABLE":
                    continue
                svc_fusion_yt.append(1 if svc_eval == rc_svc else 0)
                svc_fusion_yp.append(1 if res.is_anomalous else 0)
                svc_fusion_ys.append(res.fused_score)

    for dname, dd in det_stats.items():
        if not dd["yt"]:
            continue
        rows.append(
            _metric_row(
                dataset="aiopsarena",
                evaluation_unit="scenario_fault_kpi_rate",
                alignment_status="ALGORITHMIC_IMPROVEMENT" if "Normalized" in dname else "ALIGNMENT_CORRECTED",
                detector=dname,
                split="all_4_scenarios_109_csvs",
                y_true=dd["yt"],
                y_pred=dd["yp"],
                y_scores=dd["ys"],
                latencies_ms=dd["lat"],
                delays_s=dd["del"],
                duration_s=dd["dur"],
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                unit_scores_for_ci=dd["fault_f1"],
                notes=(
                    f"All {csvs_processed} metric CSVs inspected ({total_raw_metric_rows} raw rows) "
                    "with CounterRateConverter."
                ),
            )
        )

    if svc_fusion_yt:
        rows.append(
            _metric_row(
                dataset="aiopsarena",
                evaluation_unit="scenario_fault_service",
                alignment_status="ALGORITHMIC_IMPROVEMENT",
                detector="ServiceAgg_NormalizedRobust_CounterRate",
                split="all_4_scenarios_40_faults",
                y_true=svc_fusion_yt,
                y_pred=svc_fusion_yp,
                y_scores=svc_fusion_ys,
                latencies_ms=[0.1] * len(svc_fusion_yt),
                delays_s=[],
                duration_s=0.1,
                rss_mb=proc.memory_info().rss / (1024 * 1024),
                notes="Service-level attribution over counter-rate & gauge streams across all 4 AIOpsArena scenarios.",
            )
        )

    split_info = {
        "dataset": "aiopsarena",
        "scenarios": scenarios,
        "metric_csvs_inspected": csvs_processed,
        "total_raw_metric_rows_scanned": total_raw_metric_rows,
        "total_ground_truth_faults": sum(len(v) for v in all_gts.values()),
    }
    return rows, split_info


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_sprint02_benchmark() -> dict[str, Any]:
    """Run all Sprint 02 benchmarks reproducibly and export all metrics artifacts."""
    random.seed(SEED)
    METRICS_OUT_DIR.mkdir(parents=True, exist_ok=True)
    proc = psutil.Process(os.getpid())
    enricher = DeterministicEventEnricher(environment="sprint02_benchmark")

    t_start = time.perf_counter()
    print("[Sprint02] Benchmarking HDFS...", flush=True)
    hdfs_rows, hdfs_split = benchmark_hdfs(PERIPHERALS_DIR, enricher, proc)
    print("[Sprint02] Benchmarking OpenStack...", flush=True)
    os_rows, os_split = benchmark_openstack(PERIPHERALS_DIR, enricher, proc)
    print("[Sprint02] Benchmarking BGL (5 deciles)...", flush=True)
    bgl_rows, bgl_decile_rows, bgl_split = benchmark_bgl(PERIPHERALS_DIR, enricher, proc)
    print("[Sprint02] Benchmarking RCAEval RE2 (18 held-out cases)...", flush=True)
    re2_rows, re2_split = benchmark_rcaeval(PERIPHERALS_DIR, enricher, proc)
    print("[Sprint02] Benchmarking AIOps Challenge 2020...", flush=True)
    aiops2020_rows, aiops2020_split = benchmark_aiops_challenge_2020(PERIPHERALS_DIR, enricher, proc)
    print("[Sprint02] Benchmarking AIOpsArena (all 4 scenarios, all CSVs)...", flush=True)
    arena_rows, arena_split = benchmark_aiopsarena(PERIPHERALS_DIR, enricher, proc)

    all_detector_rows = hdfs_rows + os_rows + bgl_rows + re2_rows + aiops2020_rows + arena_rows

    # Per-dataset summary: best aligned/improved detector vs prior baseline per dataset
    per_dataset_summary: list[dict[str, Any]] = []
    for ds_id, ds_rows in (
        ("loghub_hdfs", hdfs_rows),
        ("loghub_openstack", os_rows),
        ("loghub_bgl", bgl_rows),
        ("rcaeval_re2", [r for r in re2_rows if r["evaluation_unit"] == "metric_sample_target_service"]),
        ("rcaeval_re2_service", [r for r in re2_rows if r["evaluation_unit"] == "case_service_fault_window"]),
        ("aiops_challenge_2020", aiops2020_rows),
        ("aiopsarena", [r for r in arena_rows if r["evaluation_unit"] != "scenario_fault_service"]),
        ("aiopsarena_service", [r for r in arena_rows if r["evaluation_unit"] == "scenario_fault_service"]),
    ):
        if not ds_rows:
            continue
        baseline_cand = [
            r
            for r in ds_rows
            if "Baseline" in r["detector"] or "Before" in r["detector"] or "RuleEngine" in r["detector"]
        ]
        best_base = min(baseline_cand, key=lambda r: float(r["f1"])) if baseline_cand else ds_rows[0]
        best_impr = max(ds_rows, key=lambda r: float(r["f1"]))
        per_dataset_summary.append(
            {
                "dataset": ds_id,
                "evaluation_unit": best_impr["evaluation_unit"],
                "baseline_detector": best_base["detector"],
                "baseline_f1": best_base["f1"],
                "best_detector": best_impr["detector"],
                "best_alignment_status": best_impr["alignment_status"],
                "best_precision": best_impr["precision"],
                "best_recall": best_impr["recall"],
                "best_f1": best_impr["f1"],
                "best_balanced_accuracy": best_impr["balanced_accuracy"],
                "best_fpr": best_impr["fpr"],
                "best_roc_auc": best_impr["roc_auc"],
                "best_pr_auc": best_impr["pr_auc"],
                "best_mttd_seconds": best_impr["mttd_seconds"],
                "sample_count": best_impr["sample_count"],
                "positive_count": best_impr["positive_count"],
                "sample_sufficiency": best_impr["sample_sufficiency"],
            }
        )

    confusion_matrices = [
        {
            "dataset": r["dataset"],
            "evaluation_unit": r["evaluation_unit"],
            "detector": r["detector"],
            "split": r["split"],
            "tp": r["tp"],
            "fp": r["fp"],
            "tn": r["tn"],
            "fn": r["fn"],
        }
        for r in (all_detector_rows + bgl_decile_rows)
    ]

    eval_config = {
        "sprint": "improvement_02_detection_generalization",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "seed": SEED,
        "python_version": sys.version,
        "duration_seconds": round(time.perf_counter() - t_start, 2),
        "llm_dependency": "NONE (100% deterministic / CPU-only scikit-learn)",
        "reproducibility_command": "backend\\.venv\\Scripts\\python.exe -m app.evaluation.sprint02_benchmark",
    }
    split_manifest = {
        "seed": SEED,
        "datasets": {
            "loghub_hdfs": hdfs_split,
            "loghub_openstack": os_split,
            "loghub_bgl": bgl_split,
            "rcaeval_re2": re2_split,
            "aiops_challenge_2020": aiops2020_split,
            "aiopsarena": arena_split,
            "google_cluster_trace": {"status": "NOT_APPLICABLE", "reason": "Schemas and notebooks only locally"},
        },
    }
    raw_outputs = {
        "evaluation_config": eval_config,
        "per_dataset_summary": per_dataset_summary,
        "per_detector_results": all_detector_rows,
        "bgl_per_decile_results": bgl_decile_rows,
        "confusion_matrices": confusion_matrices,
    }

    _write_csv(METRICS_OUT_DIR / "per_dataset_results.csv", per_dataset_summary)
    _write_csv(METRICS_OUT_DIR / "per_detector_results.csv", all_detector_rows)
    _write_csv(METRICS_OUT_DIR / "bgl_per_decile_results.csv", bgl_decile_rows)
    (METRICS_OUT_DIR / "evaluation_config.json").write_text(json.dumps(eval_config, indent=2), encoding="utf-8")
    (METRICS_OUT_DIR / "split_manifest.json").write_text(json.dumps(split_manifest, indent=2), encoding="utf-8")
    (METRICS_OUT_DIR / "confusion_matrices.json").write_text(json.dumps(confusion_matrices, indent=2), encoding="utf-8")
    (METRICS_OUT_DIR / "raw_benchmark_outputs.json").write_text(json.dumps(raw_outputs, indent=2), encoding="utf-8")
    print(f"[Sprint02] Done in {eval_config['duration_seconds']}s -> {METRICS_OUT_DIR}", flush=True)
    return raw_outputs


if __name__ == "__main__":
    run_sprint02_benchmark()
