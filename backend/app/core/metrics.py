"""Metrics directory verification helpers."""

from pathlib import Path

REQUIRED_METRIC_DIRS: tuple[str, ...] = (
    "phase_00_foundation",
    "phase_01_data_foundation",
    "phase_02_telemetry",
    "phase_03_detection",
    "phase_04_incident_management",
    "phase_05_agent_framework",
    "phase_06_rca",
    "phase_07_remediation",
    "phase_08_recovery",
    "phase_09_dashboard",
    "phase_10_evaluation",
    "phase_11_hardening",
    "consolidated",
    "reports",
)


def discover_metrics_directories(metrics_dir: Path) -> list[str]:
    """Return sorted subdirectory names present inside ``metrics_dir``."""
    if not metrics_dir.exists() or not metrics_dir.is_dir():
        return []
    return sorted(entry.name for entry in metrics_dir.iterdir() if entry.is_dir())


def missing_metrics_directories(metrics_dir: Path) -> list[str]:
    """Return any required phase/report directories missing from ``metrics_dir``."""
    present = set(discover_metrics_directories(metrics_dir))
    return [name for name in REQUIRED_METRIC_DIRS if name not in present]
