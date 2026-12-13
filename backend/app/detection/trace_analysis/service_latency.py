"""Per-service trace latency aggregation and rolling baseline tracking."""

import math
from collections import defaultdict, deque


class ServiceLatencyTracker:
    """Maintains bounded per-service span duration histories in milliseconds."""

    def __init__(self, *, window_size: int = 100, min_samples: int = 10) -> None:
        self.window_size = window_size
        self.min_samples = min_samples
        self._durations_ms: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=self.window_size))

    def observe(self, service: str, duration_ms: float) -> tuple[float | None, float | None]:
        """Record span latency in ms and return (baseline_mean_ms, p95_ms) before adding if warm."""
        win = self._durations_ms[service]
        mean_ms: float | None = None
        p95_ms: float | None = None
        if len(win) >= self.min_samples:
            ordered = sorted(win)
            mean_ms = sum(ordered) / len(ordered)
            idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
            p95_ms = ordered[idx]
        win.append(duration_ms)
        return mean_ms, p95_ms
