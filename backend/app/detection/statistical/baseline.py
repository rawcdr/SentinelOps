"""Per-(service, metric) rolling baseline management with warm-up and reset."""

import math
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(slots=True)
class MetricBaselineState:
    """Rolling statistics state for one (entity, metric) stream."""

    entity_key: str
    metric_name: str
    window_size: int
    min_observations: int
    config_version: str = "1.0.0"
    values: deque[float] = field(default_factory=deque)
    timestamps: deque[datetime] = field(default_factory=deque)
    ewma_mean: float | None = None
    ewma_var: float = 0.0
    last_ts: datetime | None = None
    ph_mean: float = 0.0
    ph_sum: float = 0.0
    ph_min_sum: float = 0.0
    ph_count: int = 0

    def __post_init__(self) -> None:
        self.values = deque(maxlen=self.window_size)
        self.timestamps = deque(maxlen=self.window_size)

    @property
    def is_warmed_up(self) -> bool:
        """Return True once minimum observations have been collected."""
        return len(self.values) >= self.min_observations

    def mean_and_std(self) -> tuple[float, float]:
        """Compute sample mean and population standard deviation over current window."""
        n = len(self.values)
        if n == 0:
            return 0.0, 0.0
        mean = sum(self.values) / n
        var = sum((x - mean) ** 2 for x in self.values) / n
        return mean, math.sqrt(max(0.0, var))

    def record_observation(self, value: float, ts: datetime) -> None:
        """Append a clean finite observation to the rolling window."""
        self.values.append(value)
        self.timestamps.append(ts)
        self.last_ts = ts


class BaselineManager:
    """Manages bounded per-(service, metric) baselines across live and offline streams."""

    def __init__(
        self,
        *,
        window_size: int = 30,
        min_observations: int = 10,
        max_streams: int = 2000,
        config_version: str = "1.0.0",
    ) -> None:
        self.window_size = window_size
        self.min_observations = min_observations
        self.max_streams = max_streams
        self.config_version = config_version
        self._states: dict[str, MetricBaselineState] = {}

    def get_or_create(self, entity: str, metric_name: str) -> MetricBaselineState:
        """Retrieve or create bounded baseline state for ``(entity, metric_name)``."""
        key = f"{entity}:{metric_name}"
        if key not in self._states:
            if len(self._states) >= self.max_streams:
                oldest = next(iter(self._states))
                del self._states[oldest]
            self._states[key] = MetricBaselineState(
                entity_key=entity,
                metric_name=metric_name,
                window_size=self.window_size,
                min_observations=self.min_observations,
                config_version=self.config_version,
            )
        return self._states[key]

    def fit_offline_clean(
        self,
        entity: str,
        metric_name: str,
        observations: list[tuple[datetime, float, bool]],
    ) -> MetricBaselineState:
        """Fit baseline exclusively on offline non-anomalous points (is_anomaly == False).

        Used only by offline evaluation harnesses so anomalous training intervals do not
        contaminate baselines; never exposed to live detectors.
        """
        state = self.get_or_create(entity, metric_name)
        for ts, val, is_anomaly in observations:
            if not is_anomaly and math.isfinite(val):
                state.record_observation(val, ts)
        return state

    def reset(self, entity: str | None = None) -> None:
        """Reset one entity's baselines or all tracked baselines."""
        if entity is None:
            self._states.clear()
            return
        prefix = f"{entity}:"
        for key in [k for k in self._states if k.startswith(prefix)]:
            del self._states[key]
