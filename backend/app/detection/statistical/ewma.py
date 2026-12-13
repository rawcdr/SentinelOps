"""Exponentially Weighted Moving Average (EWMA) gradual-drift detector."""

import math
from collections import defaultdict

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.detection.statistical.baseline import BaselineManager
from app.telemetry.schemas.envelope import TelemetryEnvelope


class EWMADetector:
    """Detects gradual shifts via time-interval-aware EWMA mean and variance."""

    detector_id = "stat_ewma"
    version = "1.0.0"

    def __init__(
        self,
        *,
        alpha: float = 0.3,
        min_observations: int = 10,
        deviation_sigma: float = 3.0,
        sustained_count: int = 2,
        nominal_interval_s: float = 60.0,
    ) -> None:
        self.alpha = alpha
        self.min_observations = min_observations
        self.deviation_sigma = deviation_sigma
        self.sustained_count = sustained_count
        self.nominal_interval_s = nominal_interval_s
        self.baselines = BaselineManager(
            window_size=max(30, min_observations * 2),
            min_observations=min_observations,
            config_version=self.version,
        )
        self._streak: dict[str, int] = defaultdict(int)

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Evaluate metric observation against time-adjusted EWMA baseline."""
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
        stream_key = f"{entity}:{metric_name}"

        state = self.baselines.get_or_create(entity, metric_name)
        if state.ewma_mean is None:
            state.ewma_mean = val
            state.ewma_var = 0.0
            state.record_observation(val, envelope.occurred_at)
            return None

        # Adjust smoothing factor for irregular sampling intervals
        if state.last_ts is not None:
            dt = max(1.0, (envelope.occurred_at - state.last_ts).total_seconds())
            alpha_eff = 1.0 - ((1.0 - self.alpha) ** min(5.0, dt / self.nominal_interval_s))
        else:
            alpha_eff = self.alpha

        prev_mean = state.ewma_mean
        ewma_std = math.sqrt(max(0.0, state.ewma_var))
        diff = val - prev_mean

        if len(state.values) < self.min_observations:
            state.ewma_mean = (alpha_eff * val) + ((1.0 - alpha_eff) * prev_mean)
            state.ewma_var = ((1.0 - alpha_eff) * state.ewma_var) + (alpha_eff * (diff**2))
            state.record_observation(val, envelope.occurred_at)
            return None

        denom = ewma_std if ewma_std > 1e-6 else max(1e-6, abs(prev_mean) * 0.05)
        sigma_dist = abs(diff) / denom

        if sigma_dist >= self.deviation_sigma:
            self._streak[stream_key] += 1
        else:
            self._streak[stream_key] = 0
            state.ewma_mean = (alpha_eff * val) + ((1.0 - alpha_eff) * prev_mean)
            state.ewma_var = ((1.0 - alpha_eff) * state.ewma_var) + (alpha_eff * (diff**2))
            state.record_observation(val, envelope.occurred_at)
            return None

        state.last_ts = envelope.occurred_at
        if self._streak[stream_key] < self.sustained_count:
            return None

        mag_ratio = sigma_dist / max(self.deviation_sigma, 1e-6)
        severity, sev_score = compute_severity(magnitude_ratio=mag_ratio)
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0,
            independent_signals=1,
            correlation_strength=min(1.0, sigma_dist / (self.deviation_sigma * 2.0)),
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
            anomaly_type="statistical_ewma_drift",
            severity=severity,
            observed_value=val,
            expected_value=round(prev_mean, 6),
            threshold=self.deviation_sigma,
            deviation=round(sigma_dist, 4),
            confidence=conf,
            evidence_ids=[envelope.event_id],
            source_dataset=envelope.source,
            explanation=(
                f"EWMA drift for {entity}.{metric_name}: observed={val:.3f}, "
                f"ewma_mean={prev_mean:.3f}, sigma_dist={sigma_dist:.2f} "
                f"over {self._streak[stream_key]} sustained samples."
            ),
            metadata={
                "detector_version": self.version,
                "alpha_effective": round(alpha_eff, 4),
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
