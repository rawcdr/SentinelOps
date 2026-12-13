"""Multivariate feature vector extraction without fault-label leakage."""

import math
from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

DEFAULT_FEATURES: tuple[str, ...] = (
    "cpu_utilization",
    "memory_utilization",
    "request_rate",
    "error_rate",
    "latency_ms",
    "db_pool_utilization",
)

_FEATURE_ALIASES: dict[str, tuple[str, ...]] = {
    "cpu_utilization": ("cpu", "cpu_utilization", "cpu_usage", "container_cpu_used"),
    "memory_utilization": ("mem", "memory", "memory_utilization", "mem_used"),
    "request_rate": ("request_rate", "req_rate", "qps", "requests_total", "num"),
    "error_rate": ("error_rate", "http_5xx_rate", "5xx_rate"),
    "latency_ms": ("latency", "latency_ms", "duration_ms", "avg_time", "response_time"),
    "db_pool_utilization": ("db_pool_utilization", "db_connections", "connection_pool"),
}


def map_metric_to_feature(metric_name: str) -> str | None:
    """Map an incoming metric name to one of the explicit multivariate feature slots."""
    lower = metric_name.lower()
    for feature, patterns in _FEATURE_ALIASES.items():
        if any(pat in lower for pat in patterns):
            return feature
    return None


@dataclass(slots=True)
class FeatureExtractionResult:
    """Numeric feature array plus imputation diagnostics."""

    matrix: NDArray[np.float64]
    missing_count: int
    feature_names: tuple[str, ...]


def extract_feature_matrix(
    rows: list[dict[str, float | None]],
    *,
    feature_names: tuple[str, ...] = DEFAULT_FEATURES,
    fill_medians: dict[str, float] | None = None,
) -> FeatureExtractionResult:
    """Convert raw metric dictionaries into a scaled-ready float64 matrix.

    Never reads fault labels; handles missing values via training medians (or 0.0 fallback).
    """
    missing_count = 0
    arr = np.zeros((len(rows), len(feature_names)), dtype=np.float64)
    medians = fill_medians or {}
    for r_idx, row in enumerate(rows):
        for c_idx, fname in enumerate(feature_names):
            val = row.get(fname)
            if val is None or not math.isfinite(float(val)):
                missing_count += 1
                arr[r_idx, c_idx] = float(medians.get(fname, 0.0))
            else:
                arr[r_idx, c_idx] = float(val)
    return FeatureExtractionResult(
        matrix=arr,
        missing_count=missing_count,
        feature_names=feature_names,
    )
