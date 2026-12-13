"""Page-Hinkley sequential change-point detector for sustained upward mean shifts."""

import math

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.statistical.baseline import BaselineManager
from app.telemetry.schemas.envelope import TelemetryEnvelope


class PageHinkleyDetector:
    """Detects abrupt or sustained upward mean shifts in streaming metric series."""

    detector_id = "stat_page_hinkley"
    version = "1.0.0"

    def __init__(
        self,
        *,
        delta: float = 0.05,
        lambda_threshold: float = 8.0,
        min_observations: int = 15,
    ) -> None:
        self.delta = delta
        self.lambda_threshold = lambda_threshold
        self.min_observations = min_observations
        self.baselines = BaselineManager(
            window_size=60,
            min_observations=min_observations,
            config_version=self.version,
        )

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Update running cumulative statistic and emit DetectionSignal on change point."""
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
        state.ph_count += 1
        n = state.ph_count
        prev_mean = state.ph_mean
        state.ph_mean = prev_mean + ((val - prev_mean) / n)

        # Normalize incremental shift by baseline scale when warm so thresholds stay dimensionless
        if n > 1 and len(state.values) >= 5:
            _, std = state.mean_and_std()
            scale = max(std, abs(prev_mean) * 0.05, 1e-6)
        else:
            scale = max(abs(prev_mean) * 0.1, 1.0)

        norm_diff = (val - state.ph_mean) / scale
        state.ph_sum += norm_diff - self.delta
        state.ph_min_sum = min(state.ph_min_sum, state.ph_sum)
        ph_stat = state.ph_sum - state.ph_min_sum
        state.record_observation(val, envelope.occurred_at)

        if n < self.min_observations or ph_stat <= self.lambda_threshold:
            return None

        # Reset cumulative sum after change detection to avoid duplicate re-triggers on flat shift
        state.ph_sum = 0.0
        state.ph_min_sum = 0.0
        mag_ratio = ph_stat / max(self.lambda_threshold, 1e-6)
        severity, sev_score = compute_severity(magnitude_ratio=mag_ratio)
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0,
            independent_signals=1,
            correlation_strength=min(1.0, ph_stat / (self.lambda_threshold * 2.0)),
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
            anomaly_type="statistical_mean_shift",
            severity=severity,
            observed_value=val,
            expected_value=round(prev_mean, 6),
            threshold=self.lambda_threshold,
            deviation=round(ph_stat, 4),
            confidence=conf,
            evidence_ids=[envelope.event_id],
            source_dataset=envelope.source,
            explanation=(
                f"Page-Hinkley mean shift for {entity}.{metric_name}: "
                f"stat={ph_stat:.2f} > lambda={self.lambda_threshold:.2f}."
            ),
            metadata={
                "detector_version": self.version,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
