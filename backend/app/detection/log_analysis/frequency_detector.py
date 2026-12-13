"""Sliding-window log error frequency and burst detector."""

from collections import defaultdict, deque
from datetime import datetime


class ErrorFrequencyTracker:
    """Tracks error/total log counts over sliding time windows per service."""

    def __init__(self, *, window_seconds: int = 60, burst_threshold: int = 5) -> None:
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        self._error_events: dict[str, deque[tuple[datetime, str]]] = defaultdict(lambda: deque(maxlen=500))
        self._baseline_rates: dict[str, float] = {}
        self._total_events: dict[str, int] = defaultdict(int)

    def observe(
        self,
        *,
        entity: str,
        ts: datetime,
        event_id: str,
        is_error: bool,
    ) -> tuple[int, bool, list[str]]:
        """Record log event and return (window_error_count, burst_triggered, evidence_ids)."""
        self._total_events[entity] += 1
        win = self._error_events[entity]
        while win and (ts - win[0][0]).total_seconds() > self.window_seconds:
            win.popleft()
        if is_error:
            win.append((ts, event_id))
        count = len(win)
        triggered = is_error and count >= self.burst_threshold
        return count, triggered, [eid for _, eid in list(win)[-10:]]
