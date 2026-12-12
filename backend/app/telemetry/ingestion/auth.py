"""API key authentication, payload-size enforcement, and sliding-window rate limiting."""

import hmac
import time
from collections import defaultdict, deque
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status

from app.config.settings import Settings, get_settings


class SlidingWindowRateLimiter:
    """In-memory bounded per-client sliding-window rate limiter (requests per minute)."""

    def __init__(self, *, max_rpm: int = 600, max_clients: int = 1024) -> None:
        self.max_rpm = max_rpm
        self.max_clients = max_clients
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, client_key: str) -> bool:
        """Return True if request is within rate limit, False otherwise."""
        now = time.monotonic()
        cutoff = now - 60.0
        if client_key not in self._buckets and len(self._buckets) >= self.max_clients:
            oldest_key = next(iter(self._buckets))
            del self._buckets[oldest_key]

        bucket = self._buckets[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_rpm:
            return False
        bucket.append(now)
        return True


def verify_ingestion_auth(
    settings: Annotated[Settings, Depends(get_settings)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> str:
    """Enforce API key authentication for protected ingestion and replay routes."""
    if not settings.require_ingestion_auth:
        return "auth-disabled-dev"

    expected = settings.ingestion_api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion authentication is enabled but INGESTION_API_KEY is not configured.",
        )

    presented = x_api_key
    if not presented and authorization and authorization.lower().startswith("bearer "):
        presented = authorization[7:].strip()

    if not presented or not hmac.compare_digest(presented, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingestion API key.",
        )
    return "authenticated"


async def enforce_payload_limits(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> None:
    """Reject oversized request bodies before parsing."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > settings.ingestion_max_payload_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Payload exceeds {settings.ingestion_max_payload_bytes} bytes limit.",
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            ) from exc

    body = await request.body()
    if len(body) > settings.ingestion_max_payload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Payload exceeds {settings.ingestion_max_payload_bytes} bytes limit.",
        )
