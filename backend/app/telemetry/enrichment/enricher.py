"""Deterministic enrichment adding provenance without fabricating missing trace/service fields."""

import re
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from app.data.schemas.incident import CanonicalIncidentRecord
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.metric_point import CanonicalMetricPoint
from app.data.schemas.trace import CanonicalTraceSpan
from app.telemetry.schemas.envelope import EventType, TelemetryEnvelope

_UNSAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9_.:/-]")


def sanitize_label(value: str | None, *, max_len: int = 64) -> str:
    """Sanitize a low-cardinality observability label value."""
    if not value:
        return "unknown"
    cleaned = _UNSAFE_LABEL_RE.sub("_", value.strip())
    return (cleaned[:max_len] or "unknown").lower()


class DeterministicEventEnricher:
    """Wraps canonical telemetry models into validated TelemetryEnvelope records."""

    def __init__(self, *, environment: str, schema_version: str = "1.0.0") -> None:
        self.environment = environment
        self.schema_version = schema_version

    def enrich(
        self,
        record: BaseModel,
        *,
        source_type: str,
        source: str,
        correlation_id: str,
        replay_run_id: str | None = None,
    ) -> TelemetryEnvelope:
        """Create a deterministic TelemetryEnvelope preserving all source identifiers."""
        ingested_at = datetime.now(UTC)
        payload = record.model_dump(mode="json")

        if isinstance(record, CanonicalLogEvent):
            event_id = record.event_id
            event_type: EventType = "log"
            occurred_at = record.timestamp
            # Never pass ground-truth labels as predictions; keep provenance metadata explicit
            if "anomaly_label" in payload and replay_run_id:
                payload["_source_ground_truth_preserved"] = True
        elif isinstance(record, CanonicalMetricPoint):
            event_id = record.metric_id
            event_type = "metric"
            occurred_at = record.timestamp
        elif isinstance(record, CanonicalTraceSpan):
            event_id = f"{record.trace_id}:{record.span_id}"
            event_type = "trace"
            occurred_at = record.timestamp
        elif isinstance(record, CanonicalIncidentRecord):
            event_id = record.incident_id
            event_type = "incident"
            occurred_at = record.fault_injection_time or record.start_time or ingested_at
        else:
            raise TypeError(f"Unsupported canonical record type: {type(record)!r}")

        enrichment_meta: dict[str, Any] = {
            "source_type": source_type,
            "environment": self.environment,
            "schema_version": self.schema_version,
            "ingested_at": ingested_at.isoformat(),
            "replay_run_id": replay_run_id,
        }
        if isinstance(payload.get("attributes"), dict):
            payload["attributes"] = {**payload["attributes"], "_sentinelops": enrichment_meta}
        else:
            payload["_sentinelops"] = enrichment_meta

        return TelemetryEnvelope(
            event_id=event_id,
            event_type=event_type,
            schema_version=self.schema_version,
            occurred_at=occurred_at,
            ingested_at=ingested_at,
            source=source,
            correlation_id=correlation_id,
            replay_run_id=replay_run_id,
            payload=payload,
        )
