"""Sprint 02 regression tests for adapter alignments, sequence detectors, counters, and normalization."""

from __future__ import annotations

import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.normalization.log_normalizer import normalize_anomaly_label, normalize_severity
from app.data.normalization.timestamps import normalize_timestamp_utc
from app.detection.engine.service_aggregator import ServiceAnomalyAggregator
from app.detection.log_analysis.pattern_detector import LogPatternDetector, TemplateRarityLogDetector
from app.detection.log_analysis.sequence_detector import SequenceAnomalyDetector, extract_entity_id
from app.detection.statistical.normalized_detector import NormalizedRobustDetector
from app.detection.statistical.preprocessing import CounterRateConverter
from app.telemetry.schemas.envelope import TelemetryEnvelope


def _metric_env(
    eid: str,
    ts: datetime,
    service: str,
    metric: str,
    val: float,
    *,
    metric_type: str = "gauge",
) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=eid,
        event_type="metric",
        occurred_at=ts,
        ingested_at=ts,
        source=service,
        correlation_id="c-test",
        payload={
            "metric_id": eid,
            "metric_name": metric,
            "metric_value": val,
            "metric_type": metric_type,
            "service_name": service,
            "resource_id": service,
        },
    )


def _log_env(eid: str, ts: datetime, entity: str, severity: str, msg: str) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=eid,
        event_type="log",
        occurred_at=ts,
        ingested_at=ts,
        source="test",
        correlation_id="c-log",
        payload={
            "event_id": eid,
            "service_name": entity,
            "host": entity,
            "severity": severity,
            "message": msg,
            "normalized_message": msg,
        },
    )


def test_bgl_failure_severity_and_normal_fatal_template_suppression() -> None:
    """FAILURE maps to ERROR without blind anomaly flagging; learned benign FATAL templates suppress FPs."""
    assert normalize_severity("FAILURE") == "ERROR"
    assert normalize_anomaly_label("-") == "NORMAL"
    assert normalize_anomaly_label("KERNDTLB") == "ANOMALY"

    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    train_envs = [
        _log_env(f"tr-{i}", t0 + timedelta(seconds=i * 120), "node-1", "FATAL", f"ciod: LOGIN chdir({i}) failed")
        for i in range(5)
    ] + [_log_env("tr-anom", t0 + timedelta(seconds=900), "node-2", "FATAL", "instruction TLB error interrupt")]
    train_labels = [False, False, False, False, False, True]

    # Without suppression, benign FATAL emits log_fatal_event
    raw_det = LogPatternDetector()
    raw_sig = raw_det.evaluate(
        _log_env("te-benign", t0 + timedelta(seconds=1200), "node-9", "FATAL", "ciod: LOGIN chdir(9) failed")
    )
    assert raw_sig is not None

    # With training-learned benign FATAL template suppression, benign template is suppressed
    cal_det = LogPatternDetector(require_burst_or_repeat_for_fatal=True)
    learned = cal_det.fit_normal_templates(train_envs, train_labels, min_support=3)
    assert len(learned) == 1
    assert (
        cal_det.evaluate(
            _log_env("te-benign2", t0 + timedelta(seconds=1200), "node-9", "FATAL", "ciod: LOGIN chdir(9) failed")
        )
        is None
    )

    # Novel anomaly template flagged by TemplateRarityLogDetector even on sparse traffic
    rarity = TemplateRarityLogDetector()
    rarity.fit(train_envs, train_labels)
    benign_score, benign_sig = rarity.score(
        _log_env("te-b3", t0 + timedelta(seconds=1300), "node-9", "FATAL", "ciod: LOGIN chdir(99) failed")
    )
    anom_score, anom_sig = rarity.score(
        _log_env("te-a1", t0 + timedelta(seconds=1400), "node-2", "FATAL", "instruction TLB error interrupt")
    )
    assert benign_sig is None and benign_score < 0.5
    assert anom_sig is not None and anom_score >= 0.9


def test_aiops_challenge_utc8_alignment_and_dst_handling(tmp_path: Path) -> None:
    """Naive CST fault timestamps shift -8h across date boundary to UTC while keeping raw provenance."""
    dt_res = normalize_timestamp_utc("2020/4/11 0:05", default_tz="Asia/Shanghai")
    assert dt_res.utc_dt == datetime(2020, 4, 10, 16, 5, 0, tzinfo=UTC)
    assert dt_res.raw_value == "2020/4/11 0:05"
    assert dt_res.source_timezone == "Asia/Shanghai"

    # Verify DST-aware conversion across winter (-05:00) and summer (-04:00)
    winter = normalize_timestamp_utc("2024-01-15 12:00:00", default_tz="America/New_York")
    summer = normalize_timestamp_utc("2024-07-15 12:00:00", default_tz="America/New_York")
    assert winter.utc_dt == datetime(2024, 1, 15, 17, 0, 0, tzinfo=UTC)
    assert summer.utc_dt == datetime(2024, 7, 15, 16, 0, 0, tzinfo=UTC)

    ext = tmp_path / "aiops-challenge-2020" / "extracted"
    (ext / "AIOps挑战赛数据").mkdir(parents=True)
    (ext / "故障整理（预赛）.csv").write_text(
        "index,object,fault_desrcibtion,kpi,name,container,log_time,log_block,block,start_time,duration\n"
        "1,docker,CPU fault,container_cpu_used,docker_003,c1,2020/4/11 0:05,,,,5min\n",
        encoding="utf-8-sig",
    )
    adapter = AIOpsChallenge2020Adapter(tmp_path)
    incidents = adapter.get_ground_truth()
    assert len(incidents) == 1
    assert incidents[0].fault_injection_time == datetime(2020, 4, 10, 16, 5, 0, tzinfo=UTC)
    assert incidents[0].raw_fault_injection_time == "2020/4/11 0:05"
    assert incidents[0].metadata["timezone_source"] == "Asia/Shanghai"


def test_aiopsarena_counter_classification_and_rate_conversion(tmp_path: Path) -> None:
    """Verify *_total counter classification and safe rate conversion."""
    arena_dir = tmp_path / "AIOpsArena" / "single" / "case1"
    arena_dir.mkdir(parents=True)
    with zipfile.ZipFile(arena_dir / "Case-1.zip", "w") as zf:
        zf.writestr(
            "Case-1/groundtruth/groundtruth.json",
            json.dumps(
                {
                    "timestamp": [1719256800],
                    "service": ["paymentservice"],
                    "cmdb_id": ["paymentservice-1"],
                    "failure_type": ["cpu"],
                    "duration": [540],
                }
            ),
        )
        zf.writestr(
            "Case-1/metric/cpu/kpi_cpu.csv",
            "timestamp,cmdb_id,kpi_name,value\n1719252000,paymentservice-0,container_cpu_usage_seconds_total,100.0\n",
        )
        zf.writestr(
            "Case-1/metric/mem/kpi_mem.csv",
            "timestamp,cmdb_id,kpi_name,value\n1719252000,paymentservice-0,container_memory_rss,256000.0\n",
        )

    adapter = AIOpsArenaAdapter(tmp_path)
    pts = {p.metric_name: p for p in adapter.normalize("metrics")}
    assert pts["container_cpu_usage_seconds_total"].metric_type == "counter"
    assert pts["container_cpu_usage_seconds_total"].metric_value == 100.0
    assert pts["container_memory_rss"].metric_type == "gauge"

    conv = CounterRateConverter()
    t0 = datetime(2024, 6, 24, 18, 0, 0, tzinfo=UTC)
    assert conv.process(_metric_env("m0", t0, "pay", "cpu_total", 10.0, metric_type="counter")) is None
    r1 = conv.process(_metric_env("m1", t0 + timedelta(seconds=10), "pay", "cpu_total", 20.0, metric_type="counter"))
    assert r1 is not None
    assert abs(r1.payload["metric_value"] - 1.0) < 1e-9
    assert r1.payload["raw_counter_value"] == 20.0
    assert r1.payload["metric_type"] == "gauge"
    assert r1.payload["attributes"]["counter_reset"] is False

    # Non-monotonic timestamp skipped without emitting negative spike or altering stream state
    dup_env = _metric_env("m-dup", t0 + timedelta(seconds=5), "pay", "cpu_total", 15.0, metric_type="counter")
    assert conv.process(dup_env) is None
    assert conv.skipped_non_monotonic == 1

    # Counter reset (20.0 -> 5.0 over 10s -> delta=5.0 -> 0.5/s, never negative)
    reset_env = _metric_env("m2", t0 + timedelta(seconds=20), "pay", "cpu_total", 5.0, metric_type="counter")
    r_reset = conv.process(reset_env)
    assert r_reset is not None
    assert abs(r_reset.payload["metric_value"] - 0.5) < 1e-9
    assert r_reset.payload["attributes"]["counter_reset"] is True

    # Gauges pass through untouched
    g = _metric_env("g1", t0, "pay", "mem_rss", 512.0, metric_type="gauge")
    assert conv.process(g) is g


def test_sequence_detector_for_hdfs_blocks_and_openstack_vms() -> None:
    """SequenceAnomalyDetector extracts block_id/vm_uuid cleanly and detects shortened/unusual sessions."""
    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    assert extract_entity_id({"message": "Receiving block blk_-123 src 10.0.0.1"}, entity_key="block_id") == "blk_-123"
    assert (
        extract_entity_id(
            {"message": "Terminating instance 544fd51c-4edc-4780-baae-ba1d80a0acfc"},
            entity_key="vm_uuid",
        )
        == "544fd51c-4edc-4780-baae-ba1d80a0acfc"
    )
    assert (
        extract_entity_id(
            {
                "message": (
                    "[req-e285b551-587f-4c1d-8eba-dceb2673637f admin] "
                    "[instance: 3edec1e4-9678-4a3a-a21b-a145a4ee5e61] Claim successful"
                )
            },
            entity_key="vm_uuid",
        )
        == "3edec1e4-9678-4a3a-a21b-a145a4ee5e61"
    )
    assert (
        extract_entity_id(
            {"message": "[req-e285b551-587f-4c1d-8eba-dceb2673637f admin] HTTP GET /servers"},
            entity_key="vm_uuid",
        )
        is None
    )
    assert extract_entity_id({"message": "plain line without id"}, entity_key="block_id") is None

    train_entities: dict[str, list[TelemetryEnvelope]] = {}
    for b in range(20):
        bid = f"blk_{1000 + b}"
        ts = t0 + timedelta(minutes=b)
        train_entities[bid] = [
            _log_env(f"{bid}-1", ts, "dn1", "INFO", f"Receiving block {bid}"),
            _log_env(f"{bid}-2", ts + timedelta(seconds=2), "dn1", "INFO", f"Received block {bid}"),
            _log_env(f"{bid}-3", ts + timedelta(seconds=4), "dn1", "INFO", f"Deleting block {bid}"),
        ]

    det = SequenceAnomalyDetector(entity_key="block_id", stat_threshold=2.5, contamination=0.05)
    det.fit(train_entities)

    normal_res = det.score_entity(
        "blk_ok",
        [
            _log_env("ok-1", t0, "dn2", "INFO", "Receiving block blk_ok"),
            _log_env("ok-2", t0 + timedelta(seconds=2), "dn2", "INFO", "Received block blk_ok"),
            _log_env("ok-3", t0 + timedelta(seconds=4), "dn2", "INFO", "Deleting block blk_ok"),
        ],
    )
    anom_res = det.score_entity(
        "blk_bad",
        [
            _log_env("bad-1", t0, "dn2", "INFO", "Unexpected checksum mismatch on block blk_bad"),
        ],
    )
    empty_res = det.score_entity("blk_empty", [])

    assert empty_res.telemetry_available is False and empty_res.event_count == 0
    assert anom_res.telemetry_available is True
    assert anom_res.statistical_score > normal_res.statistical_score
    assert anom_res.is_anomaly_statistical or anom_res.is_anomaly_iforest
    assert anom_res.trigger_signal is not None and anom_res.trigger_signal.anomaly_type == "log_sequence_anomaly"


def test_unit_agnostic_normalizer_and_service_unavailable_vs_normal() -> None:
    """Unit-agnostic normalizer handles fractional cores/bytes and distinguishes UNAVAILABLE."""
    det_cpu = NormalizedRobustDetector(z_threshold=3.0)
    det_cpu.fit_baseline("svc-a", "cpu_cores", [0.10, 0.12, 0.11, 0.10, 0.13, 0.11, 0.10, 0.12, 0.11, 0.10])
    det_mem = NormalizedRobustDetector(z_threshold=3.0)
    mem_base = [3.0e8, 3.05e8, 3.02e8, 3.0e8, 3.04e8, 3.01e8, 3.03e8, 3.0e8, 3.02e8, 3.01e8]
    det_mem.fit_baseline("svc-a", "mem_bytes", mem_base)

    t0 = datetime(2025, 1, 1, tzinfo=UTC)
    z_cpu_norm, sig_cpu_norm = det_cpu.score_and_evaluate(_metric_env("c1", t0, "svc-a", "cpu_cores", 0.11))
    z_cpu_spike, sig_cpu_spike = det_cpu.score_and_evaluate(_metric_env("c2", t0, "svc-a", "cpu_cores", 0.85))
    z_mem_norm, sig_mem_norm = det_mem.score_and_evaluate(_metric_env("m1", t0, "svc-a", "mem_bytes", 3.02e8))
    z_mem_spike, sig_mem_spike = det_mem.score_and_evaluate(_metric_env("m2", t0, "svc-a", "mem_bytes", 9.5e8))

    assert sig_cpu_norm is None and z_cpu_norm < 3.0
    assert sig_cpu_spike is not None and z_cpu_spike >= 3.0
    assert sig_mem_norm is None and z_mem_norm < 3.0
    assert sig_mem_spike is not None and z_mem_spike >= 3.0

    agg = ServiceAnomalyAggregator()
    agg.record_observation("svc-healthy", "metric", score=0.2)
    agg.record_observation("svc-a", "metric", score=z_cpu_spike / 3.0)
    agg.record_signal(sig_cpu_spike, normalized_score=z_cpu_spike / 3.0)

    assert agg.finalize_service("svc-missing").status == "UNAVAILABLE"
    assert agg.finalize_service("svc-healthy").status == "NORMAL"
    assert agg.finalize_service("svc-a").status == "ANOMALOUS"
