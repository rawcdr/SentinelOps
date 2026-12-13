"""Rolling Z-Score statistical anomaly detector."""

import math

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.statistical.baseline import BaselineManager
from app.telemetry.schemas.envelope import TelemetryEnvelope


class RollingZScoreDetector:
    """Computes z = (x - mean) / std over rolling per-(entity, metric) windows."""

    detector_id = "stat_rolling_zscore"
    version = "1.0.0"

    def __init__(
        self,
        *,
        window_size: int = 30,
        min_observations: int = 10,
        z_threshold: float = 3.0,
        update_baseline_on_anomaly: bool = False,
    ) -> None:
        self.z_threshold = z_threshold
        self.update_baseline_on_anomaly = update_baseline_on_anomaly
        self.baselines = BaselineManager(
            window_size=window_size,
            min_observations=min_observations,
            config_version=self.version,
        )

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Evaluate a metric TelemetryEnvelope against its rolling Z-Score baseline."""
        if envelope.event_type != "metric":
            return None
        payload = envelope.payload
        raw_val = payload.get("metric_value")
        if raw_val is None:
            return None
        val = float(raw_val)
        if not math.isfinite(val):
            return None

        metric_name = str(payload.get("metric_name") or "unknown")
        service = payload.get("service_name")
        host = payload.get("host")
        resource = payload.get("resource_id")
        entity = str(service or host or resource or envelope.source)

        state = self.baselines.get_or_create(entity, metric_name)
        if not state.is_warmed_up:
            state.record_observation(val, envelope.occurred_at)
            return None

        mean, std = state.mean_and_std()
        if std <= 1e-9:
            # Zero-variance handling: flatline baseline only fires if jump is material
            diff = abs(val - mean)
            is_anom = diff > max(1e-6, abs(mean) * 0.25)
            z_score = diff if is_anom else 0.0
        else:
            z_score = (val - mean) / std
            is_anom = abs(z_score) >= self.z_threshold

        if not is_anom:
            state.record_observation(val, envelope.occurred_at)
            return None

        if self.update_baseline_on_anomaly:
            state.record_observation(val, envelope.occurred_at)

        mag_ratio = abs(z_score) / max(self.z_threshold, 1e-6)
        severity, sev_score = compute_severity(magnitude_ratio=mag_ratio)
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0,
            independent_signals=1,
            correlation_strength=min(1.0, abs(z_score) / (self.z_threshold * 2.0)),
        )
        return DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, envelope.event_id),
            event_id=envelope.event_id,
            detector_id=self.detector_id,
            detector_type="statistical",
            timestamp=envelope.occurred_at,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=str(resource) if resource else None,
            anomaly_type="statistical_zscore_outlier",
            severity=severity,
            observed_value=val,
            expected_value=round(mean, 6),
            threshold=self.z_threshold,
            deviation=round(z_score, 4),
            confidence=conf,
            evidence_ids=[envelope.event_id],
            source_dataset=envelope.source,
            explanation=(
                f"Rolling Z-Score for {entity}.{metric_name}: observed={val:.3f}, "
                f"mean={mean:.3f}, std={std:.3f}, z={z_score:.2f} (threshold={self.z_threshold})."
            ),
            metadata={
                "detector_version": self.version,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
