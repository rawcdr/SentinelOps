"""Bounded sliding time-window buffer for recent DetectionSignals."""

from collections import deque
from datetime import datetime

from app.detection.schemas.signal import DetectionSignal


class BoundedSignalWindow:
    """Retains recent signals within ``window_seconds`` up to ``max_signals``."""

    def __init__(self, *, window_seconds: int = 180, max_signals: int = 2000) -> None:
        self.window_seconds = window_seconds
        self._signals: deque[DetectionSignal] = deque(maxlen=max_signals)

    def add(self, signal: DetectionSignal) -> None:
        """Append ``signal`` and prune expired items."""
        self.prune(signal.timestamp)
        self._signals.append(signal)

    def prune(self, now: datetime) -> None:
        """Remove signals older than ``window_seconds`` relative to ``now``."""
        while self._signals and (now - self._signals[0].timestamp).total_seconds() > self.window_seconds:
            self._signals.popleft()

    def active_signals(self, now: datetime) -> list[DetectionSignal]:
        """Return active signals within the correlation window."""
        self.prune(now)
        return list(self._signals)
