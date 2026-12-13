"""Metric preprocessing utilities: cumulative counter rate conversion and unit-agnostic baseline scaling."""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from app.telemetry.schemas.envelope import TelemetryEnvelope


@dataclass(slots=True)
class _CounterStreamState:
    last_ts: datetime
    last_val: float
    samples_seen: int = 1


class CounterRateConverter:
    """Convert cumulative monotonic counters into per-second rates safely.

    Preserves raw counter values in payload metadata (`raw_counter_value`), skips
    non-monotonic/duplicate timestamps cleanly, and handles counter resets without
    emitting negative spikes. Non-counter (`gauge`) envelopes pass through unchanged.
    """

    def __init__(self, *, max_streams: int = 5000, clamp_negative_resets: bool = True) -> None:
        self.max_streams = max_streams
        self.clamp_negative_resets = clamp_negative_resets
        self._streams: dict[str, _CounterStreamState] = {}
        self.skipped_non_monotonic: int = 0
        self.reset_events: int = 0

    def process(self, envelope: TelemetryEnvelope) -> TelemetryEnvelope | None:
        """Return a rate-converted TelemetryEnvelope for counters, or pass gauges through."""
        if envelope.event_type != "metric":
            return envelope

        payload = envelope.payload
        metric_type = str(payload.get("metric_type") or "unknown").lower()
        if metric_type != "counter":
            return envelope

        raw_val = payload.get("metric_value")
        if raw_val is None:
            return None
        val = float(raw_val)
        if not math.isfinite(val):
            return None

        metric_name = str(payload.get("metric_name") or "unknown")
        entity = str(
            payload.get("resource_id") or payload.get("service_name") or payload.get("host") or envelope.source
        )
        key = f"{entity}:{metric_name}"
        ts = envelope.occurred_at

        prev = self._streams.get(key)
        if prev is None:
            if len(self._streams) >= self.max_streams:
                oldest = next(iter(self._streams))
                del self._streams[oldest]
            self._streams[key] = _CounterStreamState(last_ts=ts, last_val=val)
            return None

        dt = (ts - prev.last_ts).total_seconds()
        if dt <= 0.0:
            # Non-monotonic or duplicate timestamp: preserve monotonic stream state, emit no rate
            self.skipped_non_monotonic += 1
            return None

        delta = val - prev.last_val
        is_reset = False
        if delta < 0.0:
            is_reset = True
            self.reset_events += 1
            # Counter reset to 0 before current sample (Prometheus rate semantics)
            delta = max(0.0, val) if self.clamp_negative_resets else 0.0

        rate = delta / dt
        prev.last_ts = ts
        prev.last_val = val
        prev.samples_seen += 1

        new_payload = dict(payload)
        new_payload["raw_counter_value"] = val
        new_payload["metric_value"] = rate
        new_payload["metric_type"] = "gauge"
        new_payload["unit"] = f"{payload.get('unit') or 'units'}/s"
        attrs = dict(payload.get("attributes") or {})
        attrs["converted_from_counter"] = True
        attrs["delta_seconds"] = round(dt, 6)
        attrs["counter_reset"] = is_reset
        new_payload["attributes"] = attrs

        return envelope.model_copy(update={"payload": new_payload})

    def reset(self) -> None:
        """Clear accumulated counter stream states."""
        self._streams.clear()
        self.skipped_non_monotonic = 0
        self.reset_events = 0


@dataclass(slots=True)
class _RobustStreamState:
    window: deque[float] = field(default_factory=deque)
    frozen_median: float | None = None
    frozen_scale: float | None = None


class RobustBaselineScaler:
    """Unit-agnostic robust baseline normalizer outputting dimensionless |z| scores.

    Computes ``(x - median) / scale`` where ``scale`` combines MAD (1.4826 * median
    absolute deviation), standard deviation fallback, and minimum relative floor so
    fractional CPU cores (0.05..19.38) and byte memory values (3e8+) behave uniformly.
    """

    def __init__(self, *, window_size: int = 60, min_observations: int = 10) -> None:
        self.window_size = window_size
        self.min_observations = min_observations
        self._streams: dict[str, _RobustStreamState] = {}

    @staticmethod
    def _compute_median_and_scale(values: list[float]) -> tuple[float, float]:
        ordered = sorted(values)
        n = len(ordered)
        mid = n // 2
        median = ordered[mid] if n % 2 == 1 else 0.5 * (ordered[mid - 1] + ordered[mid])
        abs_devs = sorted(abs(v - median) for v in ordered)
        mad = abs_devs[mid] if n % 2 == 1 else 0.5 * (abs_devs[mid - 1] + abs_devs[mid])
        robust_sigma = 1.4826 * mad
        mean = sum(ordered) / n
        std = math.sqrt(max(0.0, sum((v - mean) ** 2 for v in ordered) / n))
        floor = max(abs(median) * 0.05, 1e-6)
        scale = max(robust_sigma, std * 0.5, floor)
        return median, scale

    def fit_stream(self, entity: str, metric_name: str, baseline_values: list[float]) -> tuple[float, float]:
        """Freeze normalization center and scale strictly from pre-fault/training values."""
        clean = [float(v) for v in baseline_values if math.isfinite(float(v))]
        if not clean:
            raise ValueError(f"Cannot fit RobustBaselineScaler for {entity}:{metric_name} on empty baseline")
        median, scale = self._compute_median_and_scale(clean)
        state = self._streams.setdefault(
            f"{entity}:{metric_name}",
            _RobustStreamState(window=deque(maxlen=self.window_size)),
        )
        state.frozen_median = median
        state.frozen_scale = scale
        state.window.clear()
        for v in clean[-self.window_size :]:
            state.window.append(v)
        return median, scale

    def transform_value(
        self,
        entity: str,
        metric_name: str,
        value: float,
        *,
        update_online: bool = True,
        outlier_update_cap: float = 4.0,
    ) -> tuple[float | None, float | None, float | None]:
        """Return (robust_z, median, scale) or (None, None, None) while warming up."""
        if not math.isfinite(value):
            return None, None, None
        key = f"{entity}:{metric_name}"
        state = self._streams.get(key)
        if state is None:
            state = _RobustStreamState(window=deque(maxlen=self.window_size))
            self._streams[key] = state

        if state.frozen_median is not None and state.frozen_scale is not None:
            z = (value - state.frozen_median) / state.frozen_scale
            return z, state.frozen_median, state.frozen_scale

        if len(state.window) < self.min_observations:
            state.window.append(value)
            return None, None, None

        median, scale = self._compute_median_and_scale(list(state.window))
        z = (value - median) / scale
        if update_online and abs(z) < outlier_update_cap:
            state.window.append(value)
        return z, median, scale
