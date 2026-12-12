"""Bounded LRU idempotency store preventing duplicate downstream event processing."""

from collections import OrderedDict
from datetime import UTC, datetime


class BoundedIdempotencyStore:
    """Fixed-capacity LRU set of processed event IDs."""

    def __init__(self, max_size: int = 10_000) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self.max_size = max_size
        self._seen: OrderedDict[str, datetime] = OrderedDict()

    def seen(self, event_id: str) -> bool:
        """Return True if ``event_id`` has already been processed."""
        return event_id in self._seen

    def mark_processed(self, event_id: str) -> bool:
        """Mark ``event_id`` processed; returns False if it was already present."""
        if event_id in self._seen:
            self._seen.move_to_end(event_id)
            return False
        self._seen[event_id] = datetime.now(UTC)
        while len(self._seen) > self.max_size:
            self._seen.popitem(last=False)
        return True

    def __len__(self) -> int:
        return len(self._seen)
