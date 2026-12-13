"""Ground-truth loading and strict anti-leakage sanitization helpers."""

from __future__ import annotations

from typing import Any

from app.telemetry.schemas.envelope import TelemetryEnvelope

FORBIDDEN_INFERENCE_KEYS: frozenset[str] = frozenset(
    {
        "anomaly_label",
        "ground_truth_label",
        "ground_truth_root_cause",
        "fault_injection_time",
        "expected_root_cause",
        "ground_truth",
    }
)


def strip_ground_truth_from_dict(payload: dict[str, Any]) -> dict[str, Any]:
    """Recursively remove any ground-truth label fields before detector or agent ingestion."""
    cleaned: dict[str, Any] = {}
    for key, val in payload.items():
        if key in FORBIDDEN_INFERENCE_KEYS:
            continue
        if isinstance(val, dict):
            cleaned[key] = strip_ground_truth_from_dict(val)
        elif isinstance(val, list):
            cleaned[key] = [strip_ground_truth_from_dict(item) if isinstance(item, dict) else item for item in val]
        else:
            cleaned[key] = val
    return cleaned


def strip_ground_truth_from_envelope(envelope: TelemetryEnvelope) -> TelemetryEnvelope:
    """Return a cloned TelemetryEnvelope with zero label leakage in payload."""
    clean_payload = strip_ground_truth_from_dict(dict(envelope.payload or {}))
    return envelope.model_copy(update={"payload": clean_payload})


def assert_no_label_leakage(data: Any, *, context: str = "inference_input") -> None:
    """Raise AssertionError immediately if any forbidden ground-truth key appears in agent/detector inputs."""
    if isinstance(data, dict):
        for key, val in data.items():
            if key in FORBIDDEN_INFERENCE_KEYS:
                raise AssertionError(
                    f"Data leakage detected in {context}: forbidden key '{key}' exposed to inference pipeline."
                )
            assert_no_label_leakage(val, context=f"{context}.{key}")
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            assert_no_label_leakage(item, context=f"{context}[{idx}]")
