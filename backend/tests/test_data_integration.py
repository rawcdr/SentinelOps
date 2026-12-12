"""Integration tests exercising Phase 01 adapters against actual local peripherals/ datasets."""

import os
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.adapters.base import UnsupportedModalityError
from app.data.adapters.loghub import BGLAdapter, HDFSAdapter, OpenStackAdapter
from app.data.adapters.rcaeval import RCAEvalRE2Adapter
from app.main import create_app
from fastapi.testclient import TestClient

pytestmark = pytest.mark.skipif(
    os.getenv("CI") == "true",
    reason="Local peripherals/ datasets are excluded from CI.",
)


def _peripherals_root() -> Path:
    return Settings().resolved_peripherals_dir


def test_real_loghub_samples() -> None:
    """Stream real sample records from HDFS, BGL, and OpenStack archives."""
    root = _peripherals_root()
    hdfs = HDFSAdapter(root).normalize("logs", limit=5)
    bgl = BGLAdapter(root).normalize("logs", limit=5)
    openstack = OpenStackAdapter(root).normalize("logs", limit=5)

    assert len(hdfs) == 5
    assert len(bgl) == 5
    assert len(openstack) == 5


def test_real_aiops_challenge_2020_sample() -> None:
    """Read fault ground truth, metrics, and traces from AIOps Challenge 2020."""
    adapter = AIOpsChallenge2020Adapter(_peripherals_root())
    incidents = adapter.get_ground_truth(limit=5)
    metrics = adapter.normalize("metrics", limit=5, case_id="2020_04_11")
    traces = adapter.normalize("traces", limit=5, case_id="2020_04_11")

    assert len(incidents) == 5
    assert len(metrics) == 5
    assert len(traces) == 5


def test_real_rcaeval_re2_cases_and_missing_modality() -> None:
    """Stream real RE2 cases and confirm re2ss reports traces as NOT_AVAILABLE."""
    adapter = RCAEvalRE2Adapter(_peripherals_root())
    re2ob_metrics = adapter.normalize("metrics", limit=5, case_id="re2ob_checkoutservice_cpu_1")
    re2ob_logs = adapter.normalize("logs", limit=5, case_id="re2ob_checkoutservice_cpu_1")
    re2ob_traces = adapter.normalize("traces", limit=5, case_id="re2ob_checkoutservice_cpu_1")

    assert len(re2ob_metrics) == 5
    assert len(re2ob_logs) == 5
    assert len(re2ob_traces) == 5

    with pytest.raises(UnsupportedModalityError):
        adapter.normalize("traces", limit=1, case_id="re2ss_carts_cpu_1")


def test_real_aiopsarena_scenario() -> None:
    """Stream ground truth, logs, metrics, and traces from AIOpsArena single/case1."""
    adapter = AIOpsArenaAdapter(_peripherals_root())
    incidents = adapter.get_ground_truth(limit=5, case_id="single/case1")
    logs = adapter.normalize("logs", limit=5, case_id="single/case1")
    metrics = adapter.normalize("metrics", limit=5, case_id="single/case1")
    traces = adapter.normalize("traces", limit=5, case_id="single/case1")

    assert len(incidents) >= 1
    assert len(logs) == 5
    assert len(metrics) == 5
    assert len(traces) == 5


def test_real_datasets_api_endpoints() -> None:
    """API serves live metadata and previews from local peripherals/ safely."""
    app = create_app(Settings(app_env="test"))
    with TestClient(app) as client:
        res = client.get("/api/v1/datasets")
        assert res.status_code == 200
        assert res.json()["count"] == 8

        preview = client.get("/api/v1/datasets/rcaeval_re2/preview?modality=incidents&limit=3")
        assert preview.status_code == 200
        assert preview.json()["count"] == 3
