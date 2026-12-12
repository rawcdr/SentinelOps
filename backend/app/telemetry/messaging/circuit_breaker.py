"""Circuit breaker and bounded exponential-backoff retry utilities."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Literal


class CircuitOpenError(RuntimeError):
    """Raised when a circuit breaker is open and rejects calls."""


class CircuitBreaker:
    """Simple state-machine circuit breaker protecting external transport calls."""

    def __init__(self, *, failure_threshold: int = 5, recovery_timeout_s: float = 15.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout_s = recovery_timeout_s
        self.state: Literal["closed", "open", "half_open"] = "closed"
        self.failure_count = 0
        self.opened_at: float | None = None

    def allow_request(self) -> bool:
        """Return True if a call is permitted under the current breaker state."""
        if self.state == "closed":
            return True
        if self.state == "open" and self.opened_at is not None:
            if (time.monotonic() - self.opened_at) >= self.recovery_timeout_s:
                self.state = "half_open"
                return True
            return False
        return self.state == "half_open"

    def record_success(self) -> None:
        """Reset failure counters after a successful call."""
        self.failure_count = 0
        self.opened_at = None
        self.state = "closed"

    def record_failure(self) -> None:
        """Increment failure count and trip to open when threshold is reached."""
        self.failure_count += 1
        if self.state == "half_open" or self.failure_count >= self.failure_threshold:
            self.state = "open"
            self.opened_at = time.monotonic()


async def retry_async[T](
    fn: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 3,
    base_delay_s: float = 0.05,
    max_delay_s: float = 1.0,
) -> T:
    """Execute ``fn`` with bounded retries and exponential backoff."""
    last_exc: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return await fn()
        except Exception as exc:
            last_exc = exc
            if attempt >= max_attempts:
                break
            delay = min(max_delay_s, base_delay_s * (2 ** (attempt - 1)))
            await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc
