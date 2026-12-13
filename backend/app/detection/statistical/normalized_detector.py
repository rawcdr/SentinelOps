"""Unit-agnostic robust baseline metric detector with optional counter-to-rate preprocessing."""

from __future__ import annotations

import math

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.statistical.preprocessing import CounterRateConverter, RobustBaselineScaler
from app.telemetry.schemas.envelope import TelemetryEnvelope


class NormalizedRobustDetector:
    """Unit-agnostic robust Z-score detector supporting gauges and cumulative counters.

    Converts cumulative counters to per-second rates when enabled, normalizes each
    `(entity, metric_name)` stream by its pre-fault or online rolling robust median/MAD
    scale, and emits a DetectionSignal without hardcoded unit thresholds.
    """

    detector_id = "stat_normalized_robust"
    version = "1.0.0"

    def __init__(
        self,
        *,
        z_threshold: float = 3.0,
        window_size: int = 60,
        min_observations: int = 10,
        convert_counters: bool = True,
        update_online: bool = True,
    ) -> None:
        self.z_threshold = z_threshold
        self.update_online = update_online
        self.convert_counters = convert_counters
        self.counter_converter = CounterRateConverter()
        self.scaler = RobustBaselineScaler(window_size=window_size, min_observations=min_observations)

    def fit_baseline(self, entity: str, metric_name: str, baseline_values: list[float]) -> tuple[float, float]:
        """Freeze pre-fault baseline center & scale for `(entity, metric_name)`."""
        return self.scaler.fit_stream(entity, metric_name, baseline_values)

    def score_and_evaluate(self, envelope: TelemetryEnvelope) -> tuple[float, DetectionSignal | None]:
        """Return (abs_robust_z, DetectionSignal | None) for metric envelope."""
        proc_env = self.counter_converter.process(envelope) if self.convert_counters else envelope
        if proc_env is None or proc_env.event_type != "metric":
            return 0.0, None

        payload = proc_env.payload
        raw_val = payload.get("metric_value")
        if raw_val is None:
            return 0.0, None
        val = float(raw_val)
        if not math.isfinite(val):
            return 0.0, None

        metric_name = str(payload.get("metric_name") or "unknown")
        service = payload.get("service_name")
        host = payload.get("host")
        resource = payload.get("resource_id")
        entity = str(service or resource or host or proc_env.source)

        robust_z, median, scale = self.scaler.transform_value(
            entity,
            metric_name,
            val,
            update_online=self.update_online,
        )
        if robust_z is None or median is None or scale is None:
            return 0.0, None

        abs_z = abs(robust_z)
        if abs_z < self.z_threshold:
            return abs_z, None

        mag_ratio = abs_z / max(self.z_threshold, 1e-6)
        severity, sev_score = compute_severity(magnitude_ratio=mag_ratio)
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0,
            independent_signals=1,
            correlation_strength=min(1.0, abs_z / (self.z_threshold * 2.0)),
        )
        sig = DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, proc_env.event_id),
            event_id=proc_env.event_id,
            detector_id=self.detector_id,
            detector_type="statistical",
            timestamp=proc_env.occurred_at,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=str(resource) if resource else None,
            anomaly_type="statistical_robust_normalized_outlier",
            severity=severity,
            observed_value=round(val, 6),
            expected_value=round(median, 6),
            threshold=self.z_threshold,
            deviation=round(robust_z, 4),
            confidence=conf,
            evidence_ids=[proc_env.event_id],
            source_dataset=proc_env.source,
            explanation=(
                f"Unit-agnostic robust baseline outlier for {entity}.{metric_name}: "
                f"value={val:.4f}, baseline_median={median:.4f}, scale={scale:.4f}, "
                f"robust_z={robust_z:.2f} (threshold={self.z_threshold})."
            ),
            metadata={
                "detector_version": self.version,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
                "converted_from_counter": bool((payload.get("attributes") or {}).get("converted_from_counter", False)),
            },
        )
        return abs_z, sig

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Standard Phase 03 detector interface returning DetectionSignal | None."""
        _, sig = self.score_and_evaluate(envelope)
        return sig
