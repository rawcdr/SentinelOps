"""Canonical NATS JetStream message envelope wrapping normalized telemetry records."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EventType = Literal["log", "metric", "trace", "incident", "ingestion_error"]


class TelemetryEnvelope(BaseModel):
    """Durable event envelope transported over NATS JetStream."""

    event_id: str = Field(description="Deterministic idempotency & event identifier.")
    event_type: EventType = Field(description="Signal type carried in payload.")
    schema_version: str = Field(default="1.0.0", description="Envelope and canonical schema version.")
    occurred_at: datetime = Field(description="UTC timestamp when the event originated at source.")
    ingested_at: datetime = Field(description="UTC timestamp when SentinelOps ingested the event.")
    source: str = Field(description="Dataset ID or live service identifier.")
    correlation_id: str = Field(description="Request, trace, or replay correlation identifier.")
    replay_run_id: str | None = Field(
        default=None, description="Replay run identifier if replayed from historical dataset."
    )
    payload: dict[str, Any] = Field(description="Canonical normalized event payload.")
