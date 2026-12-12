"""Unit tests for canonical schemas, normalization, writers, adapters, and dataset API."""

import io
import json
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from app.config.settings import Settings
from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.adapters.base import UnsupportedModalityError
from app.data.adapters.google_cluster import GoogleClusterTraceAdapter
from app.data.adapters.loghub import BGLAdapter, HDFSAdapter, OpenStackAdapter
from app.data.adapters.opentelemetry_demo import OpenTelemetryDemoAdapter
from app.data.adapters.rcaeval import RCAEvalRE2Adapter
from app.data.normalization.log_normalizer import (
    normalize_anomaly_label,
    normalize_log_message,
    normalize_severity,
)
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.processing.jsonl_writer import iter_jsonl, write_models_jsonl
from app.data.processing.parquet_writer import write_models_parquet
from app.data.processing.streaming import iter_parquet_batches
from app.data.registry import DatasetRegistry, build_default_adapter_registry
from app.data.schemas import (
    CanonicalIncidentRecord,
    CanonicalLogEvent,
    CanonicalMetricPoint,
    CanonicalTraceSpan,
)
from app.data.validation.data_quality import DataQualityTracker
from app.data.validation.integrity_checks import validate_safe_identifier
from app.main import create_app
from fastapi.testclient import TestClient


def test_timestamp_normalization_formats_and_anomalies() -> None:
    """UTC timestamp normalizer handles multi-scale epochs, log formats, and anomalies."""
    assert normalize_timestamp_utc(1705353846).utc_dt == datetime(2024, 1, 15, 21, 24, 6, tzinfo=UTC)
    assert normalize_timestamp_utc(1586534693000).source_timezone == "UTC"
    us = normalize_timestamp_utc(1719252007044445)
    assert us.utc_dt is not None and us.utc_dt.year == 2024

    hdfs = normalize_timestamp_utc("081109 203518")
    assert hdfs.utc_dt == datetime(2008, 11, 9, 20, 35, 18, tzinfo=UTC)
    assert hdfs.source_timezone == "UNSPECIFIED"

    bgl = normalize_timestamp_utc("2005-06-03-15.42.50.363779")
    assert bgl.utc_dt == datetime(2005, 6, 3, 15, 42, 50, 363779, tzinfo=UTC)

    bad = normalize_timestamp_utc("not-a-timestamp")
    assert bad.utc_dt is None and bad.is_anomaly is True

    oob = normalize_timestamp_utc("1970-01-01T00:00:00Z")
    assert oob.utc_dt is None and oob.is_anomaly is True


def test_log_and_metric_normalization_and_lineage() -> None:
    """Normalization preserves raw messages/labels and rejects non-finite floats."""
    raw = "Receiving  block blk_-1608999687919862906 src: /10.250.19.102:54106"
    norm = normalize_log_message(raw)
    assert "<BLK>" in norm and "<IP>" in norm
    assert "blk_-1608999687919862906" in raw
    assert normalize_severity("WARNING") == "WARN"
    assert normalize_severity("mystery") == "UNKNOWN"
    assert normalize_anomaly_label("Normal") == "NORMAL"
    assert normalize_anomaly_label("Anomaly") == "ANOMALY"
    assert normalize_anomaly_label("-") == "NORMAL"
    assert normalize_anomaly_label("KERNDTLB") == "ANOMALY"

    assert parse_finite_float("3.14") == 3.14
    assert parse_finite_float(float("nan")) is None
    assert parse_finite_float(float("inf")) is None
    assert build_deterministic_id("a", "b") == build_deterministic_id("a", "b")


def test_canonical_schemas_and_parquet_jsonl_roundtrip(tmp_path: Path) -> None:
    """Canonical models serialize cleanly to Parquet (with projection) and JSONL."""
    ts = datetime(2024, 6, 24, 18, 0, 0, tzinfo=UTC)
    logs = [
        CanonicalLogEvent(
            event_id="e1",
            timestamp=ts,
            source_dataset="test",
            source_file="f.log",
            source_record_id="1",
            message="hello",
            normalized_message="hello",
            anomaly_label="NORMAL",
        )
    ]
    pq_path = tmp_path / "logs.parquet"
    jl_path = tmp_path / "logs.jsonl"
    assert write_models_parquet(logs, pq_path) == 1
    assert write_models_jsonl(logs, jl_path) == 1

    batches = list(iter_parquet_batches(pq_path, columns=["event_id", "message"]))
    assert batches == [[{"event_id": "e1", "message": "hello"}]]
    jl_rows = list(iter_jsonl(jl_path))
    assert jl_rows[0]["event_id"] == "e1"

    m = CanonicalMetricPoint(
        metric_id="m1",
        timestamp=ts,
        source_dataset="test",
        metric_name="cpu",
        metric_value=42.5,
    )
    t = CanonicalTraceSpan(
        trace_id="t1",
        span_id="s1",
        timestamp=ts,
        duration=12.0,
        duration_unit="ms",
        source_dataset="test",
    )
    inc = CanonicalIncidentRecord(
        incident_id="i1",
        source_dataset="test",
        scenario_id="sc1",
        ground_truth_root_cause="checkoutservice",
    )
    assert m.metric_value == 42.5
    assert t.parent_span_id is None
    assert inc.ground_truth_root_cause == "checkoutservice"


def test_data_quality_tracker_and_safe_identifiers() -> None:
    """DataQualityTracker counts duplicates and invalid rows without silent drops."""
    tracker = DataQualityTracker("test_ds")
    assert tracker.record_valid("k1", ["host"]) is True
    assert tracker.record_valid("k1") is False  # duplicate
    tracker.record_invalid("bad ts", timestamp_anomaly=True)
    tracker.record_skipped("blank")
    report = tracker.to_report({"logs": "AVAILABLE"})
    assert report.total_inspected == 4
    assert report.valid_records == 1
    assert report.duplicate_records == 1
    assert report.invalid_records == 1
    assert report.skipped_records == 1
    assert report.timestamp_anomalies == 1
    assert report.missing_field_counts == {"host": 1}

    assert validate_safe_identifier("rcaeval_re2") == "rcaeval_re2"
    with pytest.raises(ValueError):
        validate_safe_identifier("../secret")


def _build_fixture_peripherals(root: Path) -> Path:
    """Create tiny synthetic fixtures mimicking all 8 dataset directory structures."""
    periph = root / "peripherals"

    # 1. HDFS_v1.zip
    (periph / "loghub").mkdir(parents=True)
    with zipfile.ZipFile(periph / "loghub" / "HDFS_v1.zip", "w") as zf:
        zf.writestr(
            "HDFS.log",
            "081109 203518 143 INFO dfs.DataNode: Receiving block blk_-1608999687919862906\n" "MALFORMED LINE\n",
        )
        zf.writestr("preprocessed/anomaly_label.csv", "BlockId,Label\nblk_-1608999687919862906,Normal\n")

    # 2. BGL.zip
    with zipfile.ZipFile(periph / "loghub" / "BGL.zip", "w") as zf:
        zf.writestr(
            "BGL.log",
            "- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.363779 "
            "R02-M1-N0-C:J12-U11 RAS KERNEL INFO cache parity error corrected\n",
        )

    # 3. OpenStack.tar.gz
    with tarfile.open(periph / "loghub" / "OpenStack.tar.gz", "w:gz") as tf:
        for name, data in [
            ("anomaly_labels.txt", b"544fd51c-4edc-4780-baae-ba1d80a0acfc\n"),
            (
                "openstack_normal1.log",
                b"nova-api.log.1 2017-05-16 00:00:00.008 25746 INFO nova.server [req-1] ok\n",
            ),
            (
                "openstack_abnormal.log",
                b"nova-compute.log.1 2017-05-14 19:39:02.007 2931 ERROR nova.virt "
                b"[req-2] failed instance 544fd51c-4edc-4780-baae-ba1d80a0acfc\n",
            ),
        ]:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    # 4. AIOps Challenge 2020
    aiops_ext = periph / "aiops-challenge-2020" / "extracted"
    aiops_data = aiops_ext / "AIOps挑战赛数据"
    aiops_data.mkdir(parents=True)
    (aiops_ext / "故障整理（预赛）.csv").write_text(
        "index,object,fault_desrcibtion,kpi,name,container,log_time,log_block,block,start_time,duration\n"
        "1,docker,CPU fault,container_cpu_used,docker_003,container_001,2020/4/11 0:05,,,,5min\n",
        encoding="utf-8-sig",
    )
    with zipfile.ZipFile(aiops_data / "2020_04_11.zip", "w") as zf:
        zf.writestr(
            "2020_04_11/平台指标/os_linux.csv",
            "itemid,name,bomc_id,timestamp,value,cmdb_id\n1,Page_po,ZJ-1,1586534693000,1984,os_003\n",
        )
        zf.writestr(
            "2020_04_11/调用链指标/trace_csf.csv",
            "callType,startTime,elapsedTime,success,traceId,id,pid,cmdb_id,serviceName\n"
            "CSF,1586534660852,361.0,True,tr1,sp1,None,os_021,csf_001\n",
        )

    # 5. RCAEval RE2
    re2 = periph / "RCAEval" / "RE2"
    (re2 / "re2ob_checkoutservice_cpu_1").mkdir(parents=True)
    (re2 / "re2ss_carts_cpu_1").mkdir(parents=True)
    cases_tbl = pa.table(
        {
            "case": ["re2ob_checkoutservice_cpu_1", "re2ss_carts_cpu_1"],
            "suite": ["RE2", "RE2"],
            "dataset": ["RE2-OB", "RE2-SS"],
            "system": ["ob", "ss"],
            "system_name": ["Online Boutique", "Sock Shop"],
            "root_cause_service": ["checkoutservice", "carts"],
            "fault": ["cpu", "cpu"],
            "fault_description": ["CPU stress", "CPU stress"],
            "inject_time": [1705354566, 1705596179],
            "time_start": [1705353846, 1705595459],
            "time_end": [1705355286, 1705596899],
            "has_logs": [True, True],
            "has_traces": [True, False],
        }
    )
    pq.write_table(cases_tbl, re2 / "cases.parquet")
    pq.write_table(
        pa.table({"time": [1705353846], "checkoutservice_cpu": [12.5]}),
        re2 / "re2ob_checkoutservice_cpu_1" / "metrics.parquet",
    )
    pq.write_table(
        pa.table({"timestamp": [1705353846], "container_name": ["checkoutservice"], "message": ["ok"]}),
        re2 / "re2ob_checkoutservice_cpu_1" / "logs.parquet",
    )
    pq.write_table(
        pa.table(
            {
                "traceID": ["t1"],
                "spanID": ["s1"],
                "parentSpanID": [None],
                "serviceName": ["checkoutservice"],
                "operationName": ["PlaceOrder"],
                "startTime": [1705353846000000],
                "duration": [120],
                "statusCode": [0],
            }
        ),
        re2 / "re2ob_checkoutservice_cpu_1" / "traces.parquet",
    )

    # 6. AIOpsArena
    arena = periph / "AIOpsArena" / "single" / "case1"
    arena.mkdir(parents=True)
    with zipfile.ZipFile(arena / "Case-1.zip", "w") as zf:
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
            "Case-1/log/log.csv",
            ",log_id,timestamp,date,cmdb_id,message\n"
            "0,l1,1719252003.685,2024-06-24T18:00:03.685Z,cartservice-1,GetCartAsync\n",
        )
        zf.writestr(
            "Case-1/metric/istio/kpi.csv",
            "timestamp,cmdb_id,kpi_name,value\n1719252000,cartservice-0,istio_requests_total,10.0\n",
        )
        zf.writestr(
            "Case-1/trace/trace.csv",
            ",timestamp,cmdb_id,span_id,trace_id,duration,type,status_code,operation_name,parent_span\n"
            "0,1719252007044445,frontend,sp1,tr1,25180,request,0,/op,\n",
        )

    # 7. Google Cluster Trace
    gct = periph / "Google-Cluster-Trace"
    gct.mkdir(parents=True)
    (gct / "clusterdata_trace_format_v3.proto").write_text(
        "message Resources {}\nmessage InstanceEvent {}\n", encoding="utf-8"
    )

    # 8. OpenTelemetry Demo
    otel = periph / "OpenTelemetry-Demo"
    otel.mkdir(parents=True)
    (otel / "compose.yaml").write_text(
        "services:\n  frontend:\n    image: x\n  cart:\n    image: y\n", encoding="utf-8"
    )
    return periph


def test_all_adapters_and_registry_with_fixtures(tmp_path: Path) -> None:
    """All 8 registered adapters inspect, normalize, validate, and report NOT_AVAILABLE cleanly."""
    periph = _build_fixture_peripherals(tmp_path)
    reg = DatasetRegistry(periph, build_default_adapter_registry())
    assert len(reg.list_dataset_ids()) == 8

    hdfs_rep = HDFSAdapter(periph).validate(sample_limit=10)
    assert hdfs_rep.valid_records == 1 and hdfs_rep.invalid_records == 1

    bgl_logs = BGLAdapter(periph).normalize("logs", limit=5)
    assert len(bgl_logs) == 1
    assert isinstance(bgl_logs[0], CanonicalLogEvent)
    assert bgl_logs[0].anomaly_label == "NORMAL"

    os_logs = OpenStackAdapter(periph).normalize("logs", limit=5)
    assert len(os_logs) == 2
    assert isinstance(os_logs[1], CanonicalLogEvent)
    assert os_logs[1].anomaly_label == "ANOMALY"

    aiops2020 = AIOpsChallenge2020Adapter(periph)
    assert len(aiops2020.get_ground_truth()) == 1
    assert len(aiops2020.normalize("metrics", limit=5)) == 1
    assert len(aiops2020.normalize("traces", limit=5)) == 1
    with pytest.raises(UnsupportedModalityError):
        aiops2020.normalize("logs")

    re2 = RCAEvalRE2Adapter(periph)
    assert len(re2.normalize("metrics", case_id="re2ob_checkoutservice_cpu_1")) == 1
    assert len(re2.normalize("traces", case_id="re2ob_checkoutservice_cpu_1")) == 1
    with pytest.raises(UnsupportedModalityError):
        re2.normalize("traces", case_id="re2ss_carts_cpu_1")

    arena = AIOpsArenaAdapter(periph)
    assert len(arena.get_ground_truth()) == 1
    assert len(arena.normalize("logs")) == 1
    assert len(arena.normalize("metrics")) == 1
    assert len(arena.normalize("traces")) == 1

    gct = GoogleClusterTraceAdapter(periph)
    assert gct.validate().valid_records == 2
    assert gct.modality_availability["logs"] == "NOT_AVAILABLE"

    otel = OpenTelemetryDemoAdapter(periph)
    assert otel.validate().valid_records == 2


def test_dataset_api_endpoints(tmp_path: Path) -> None:
    """Dataset REST endpoints return metadata, stats, validation, previews, and 404/400."""
    periph = _build_fixture_peripherals(tmp_path)
    app = create_app(Settings(app_env="test", peripherals_dir=periph))

    with TestClient(app) as client:
        resp = client.get("/api/v1/datasets")
        assert resp.status_code == 200
        assert resp.json()["count"] == 8

        detail = client.get("/api/v1/datasets/rcaeval_re2")
        assert detail.status_code == 200
        assert detail.json()["dataset_id"] == "rcaeval_re2"

        stats = client.get("/api/v1/datasets/opentelemetry_demo/statistics")
        assert stats.status_code == 200
        assert stats.json()["case_count"] == 2

        val = client.get("/api/v1/datasets/loghub_hdfs/validation?sample_limit=10")
        assert val.status_code == 200
        assert val.json()["valid_records"] == 1

        prev = client.get("/api/v1/datasets/aiopsarena/preview?modality=logs&limit=5")
        assert prev.status_code == 200
        assert prev.json()["count"] == 1

        assert client.get("/api/v1/datasets/nonexistent").status_code == 404
        assert client.get("/api/v1/datasets/google_cluster_trace/preview?modality=logs").status_code == 400
        assert client.get("/api/v1/datasets/bad..id").status_code == 400
