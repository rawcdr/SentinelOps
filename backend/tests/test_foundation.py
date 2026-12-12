"""Phase 00 foundation tests: startup, health, config, datasets, and metrics."""

import os
from pathlib import Path

import pytest
from app.config.settings import Settings
from app.core.datasets import discover_datasets
from app.core.metrics import REQUIRED_METRIC_DIRS, missing_metrics_directories
from app.main import create_app
from fastapi.testclient import TestClient


def test_app_startup_and_health_endpoint() -> None:
    """FastAPI app starts cleanly via lifespan and serves GET /health."""
    settings = Settings(app_env="test", app_version="0.1.0")
    app = create_app(settings=settings)

    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "SentinelOps"
    assert payload["version"] == "0.1.0"
    assert payload["environment"] == "test"
    assert "timestamp" in payload


def test_configuration_loading_overrides(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Settings loads defaults and honors environment variable overrides."""
    monkeypatch.setenv("APP_ENV", "ci")
    monkeypatch.setenv("API_PORT", "8080")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.2:3b")

    settings = Settings(repo_root=tmp_path)
    assert settings.app_env == "ci"
    assert settings.api_port == 8080
    assert settings.ollama_model == "llama3.2:3b"
    assert settings.resolved_peripherals_dir == tmp_path / "peripherals"
    assert settings.resolved_metrics_dir == tmp_path / "metrics"


def test_dataset_directory_discovery_helper(tmp_path: Path) -> None:
    """Dataset discovery lists subdirectories and counts non-hidden files read-only."""
    peripherals = tmp_path / "peripherals"
    (peripherals / "loghub").mkdir(parents=True)
    (peripherals / "loghub" / "BGL.zip").write_bytes(b"sample")
    (peripherals / "RCAEval" / ".cache").mkdir(parents=True)
    (peripherals / "RCAEval" / ".cache" / "ignored.txt").write_text("x", encoding="utf-8")
    (peripherals / "RCAEval" / "cases.parquet").write_bytes(b"parquet")

    found = discover_datasets(peripherals)
    assert [d.name for d in found] == ["loghub", "RCAEval"]
    assert found[0].file_count == 1
    assert found[1].file_count == 1


def test_local_peripherals_datasets_present() -> None:
    """Verify locally collected peripheral datasets exist when running outside CI."""
    if os.getenv("CI") == "true":
        return

    settings = Settings()
    found = {d.name: d for d in discover_datasets(settings.resolved_peripherals_dir)}
    expected = {
        "aiops-challenge-2020",
        "AIOpsArena",
        "Google-Cluster-Trace",
        "loghub",
        "OpenTelemetry-Demo",
        "RCAEval",
    }
    assert expected.issubset(found.keys())
    for name in expected:
        assert found[name].file_count >= 1


def test_metrics_directory_helper_and_local_structure(tmp_path: Path) -> None:
    """Metrics directory check detects missing dirs and validates local metrics/ tree."""
    assert missing_metrics_directories(tmp_path) == list(REQUIRED_METRIC_DIRS)

    for name in REQUIRED_METRIC_DIRS:
        (tmp_path / name).mkdir()
    assert missing_metrics_directories(tmp_path) == []

    if os.getenv("CI") == "true":
        return

    settings = Settings()
    assert missing_metrics_directories(settings.resolved_metrics_dir) == []
