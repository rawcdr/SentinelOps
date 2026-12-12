"""Unified telemetry ingestion pipeline (validation, normalization, enrichment, publish)."""

import uuid
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from prometheus_client import Counter, Histogram
from pydantic import BaseModel

from app.data.normalization.log_normalizer import normalize_log_message, normalize_severity
from app.data.normalization.metric_normalizer import parse_finite_float
from app.data.normalization.timestamps import build_deterministic_id, normalize_timestamp_utc
from app.data.normalization.trace_normalizer import normalize_duration, normalize_parent_span
from app.data.schemas.log_event import CanonicalLogEvent
from app.data.schemas.metric_point import CanonicalMetricPoint
from app.data.schemas.trace import CanonicalTraceSpan
from app.telemetry.consumers.idempotency import BoundedIdempotencyStore
from app.telemetry.enrichment.enricher import DeterministicEventEnricher, sanitize_label
from app.telemetry.publishers.event_publisher import BackpressureError, EventPublisher
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import (
    IngestedErrorRecord,
    IngestionAckResponse,
    IngestionStatsResponse,
    LogIngestItem,
    MetricIngestItem,
    TraceIngestItem,
)

INGESTION_EVENTS_TOTAL = Counter(
    "sentinelops_ingestion_events_total",
    "Total telemetry events processed by the ingestion gateway.",
    ["signal", "outcome"],
)
INGESTION_REQUEST_DURATION = Histogram(
    "sentinelops_ingestion_request_duration_seconds",
    "Ingestion batch processing latency in seconds.",
    ["signal"],
)


@dataclass(slots=True)
class PipelineCounters:
    """Mutable counters exposed via GET /api/v1/ingestion/statistics."""

    total_received: int = 0
    logs_received: int = 0
    metrics_received: int = 0
    traces_received: int = 0
    valid_events: int = 0
    invalid_events: int = 0
    rejected_events: int = 0
    duplicate_events: int = 0
    published_events: int = 0
    consumed_events: int = 0
    quarantined_events: int = 0
    consumer_retries: int = 0
    dlq_events: int = 0


class IngestionPipeline:
    """Validates, normalizes, enriches, deduplicates, and publishes telemetry events."""

    def __init__(
        self,
        *,
        publisher: EventPublisher,
        enricher: DeterministicEventEnricher,
        idempotency_store: BoundedIdempotencyStore | None = None,
        max_batch_size: int = 1000,
    ) -> None:
        self.publisher = publisher
        self.enricher = enricher
        self.idempotency = idempotency_store or BoundedIdempotencyStore()
        self.max_batch_size = max_batch_size
        self.counters = PipelineCounters()

    async def _quarantine_error(
        self,
        *,
        source: str,
        event_type: str,
        reason: str,
        correlation_id: str,
        replay_run_id: str | None = None,
        raw_snippet: dict[str, object] | None = None,
    ) -> None:
        self.counters.invalid_events += 1
        self.counters.quarantined_events += 1
        INGESTION_EVENTS_TOTAL.labels(signal=sanitize_label(event_type), outcome="quarantined").inc()
        err = IngestedErrorRecord(
            error_id=build_deterministic_id(source, event_type, reason, str(uuid.uuid4())),
            occurred_at=datetime.now(UTC),
            source=source,
            event_type=event_type,
            reason=reason,
            raw_snippet=raw_snippet or {},
            correlation_id=correlation_id,
            replay_run_id=replay_run_id,
        )
        with suppress(Exception):
            await self.publisher.publish_error(err)

    async def ingest_canonical_record(
        self,
        record: BaseModel,
        *,
        source_type: str,
        source: str,
        correlation_id: str,
        replay_run_id: str | None = None,
    ) -> tuple[bool, bool, TelemetryEnvelope]:
        """Enrich, deduplicate, and publish an already-canonical Phase 01 record."""
        envelope = self.enricher.enrich(
            record,
            source_type=source_type,
            source=source,
            correlation_id=correlation_id,
            replay_run_id=replay_run_id,
        )
        self.counters.total_received += 1
        if envelope.event_type == "log":
            self.counters.logs_received += 1
        elif envelope.event_type == "metric":
            self.counters.metrics_received += 1
        elif envelope.event_type == "trace":
            self.counters.traces_received += 1

        if not self.idempotency.mark_processed(envelope.event_id):
            self.counters.duplicate_events += 1
            INGESTION_EVENTS_TOTAL.labels(signal=envelope.event_type, outcome="duplicate").inc()
            return False, True, envelope

        published = await self.publisher.publish(envelope)
        self.counters.valid_events += 1
        if published:
            self.counters.published_events += 1
            INGESTION_EVENTS_TOTAL.labels(signal=envelope.event_type, outcome="published").inc()
        else:
            self.counters.duplicate_events += 1
            INGESTION_EVENTS_TOTAL.labels(signal=envelope.event_type, outcome="duplicate").inc()
        return published, not published, envelope

    async def ingest_logs(
        self,
        *,
        source: str,
        items: list[LogIngestItem],
        correlation_id: str | None = None,
        request_id: str | None = None,
    ) -> IngestionAckResponse:
        """Validate, normalize, enrich, and publish a batch of log items."""
        req_id = request_id or str(uuid.uuid4())
        corr_id = correlation_id or req_id
        accepted = 0
        duplicates = 0
        rejected = 0
        published_count = 0
        quarantined = 0
        errors: list[str] = []

        with INGESTION_REQUEST_DURATION.labels(signal="log").time():
            for idx, item in enumerate(items):
                norm_ts = normalize_timestamp_utc(item.timestamp)
                if norm_ts.utc_dt is None:
                    rejected += 1
                    quarantined += 1
                    self.counters.total_received += 1
                    self.counters.logs_received += 1
                    self.counters.rejected_events += 1
                    reason = f"log[{idx}]: {norm_ts.error}"
                    errors.append(reason)
                    await self._quarantine_error(
                        source=source,
                        event_type="log",
                        reason=reason,
                        correlation_id=corr_id,
                        raw_snippet={"message": item.message[:160]},
                    )
                    continue

                rec_id = item.source_record_id or f"{corr_id}:{idx}"
                event_id = build_deterministic_id(
                    source,
                    rec_id,
                    str(norm_ts.raw_value),
                    item.message,
                )
                canonical = CanonicalLogEvent(
                    event_id=event_id,
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=norm_ts.raw_value,
                    source_timezone=norm_ts.source_timezone,
                    source_dataset=source,
                    source_file="live_api",
                    source_record_id=rec_id,
                    service_name=item.source_service,
                    host=item.host,
                    severity=normalize_severity(item.severity),
                    component=item.component,
                    message=item.message,
                    normalized_message=normalize_log_message(item.message),
                    trace_id=item.trace_id,
                    span_id=item.span_id,
                    attributes=item.attributes,
                )
                try:
                    pub, dup, _ = await self.ingest_canonical_record(
                        canonical,
                        source_type="live_http",
                        source=source,
                        correlation_id=corr_id,
                    )
                except BackpressureError as exc:
                    raise exc
                if dup:
                    duplicates += 1
                elif pub:
                    accepted += 1
                    published_count += 1

        status_str: Literal["accepted", "partial", "rejected"] = "accepted"
        if rejected > 0 and accepted > 0:
            status_str = "partial"
        elif rejected > 0 and accepted == 0 and duplicates == 0:
            status_str = "rejected"

        return IngestionAckResponse(
            request_id=req_id,
            correlation_id=corr_id,
            status=status_str,
            received_count=len(items),
            accepted_count=accepted,
            duplicate_count=duplicates,
            rejected_count=rejected,
            published_count=published_count,
            quarantined_count=quarantined,
            transport_mode=self.publisher.transport_mode,
            errors=errors[:10],
        )

    async def ingest_metrics(
        self,
        *,
        source: str,
        items: list[MetricIngestItem],
        correlation_id: str | None = None,
        request_id: str | None = None,
    ) -> IngestionAckResponse:
        """Validate, normalize, enrich, and publish a batch of metric points."""
        req_id = request_id or str(uuid.uuid4())
        corr_id = correlation_id or req_id
        accepted = 0
        duplicates = 0
        rejected = 0
        published_count = 0
        quarantined = 0
        errors: list[str] = []

        with INGESTION_REQUEST_DURATION.labels(signal="metric").time():
            for idx, item in enumerate(items):
                norm_ts = normalize_timestamp_utc(item.timestamp)
                val = parse_finite_float(item.metric_value)
                if norm_ts.utc_dt is None or val is None:
                    rejected += 1
                    quarantined += 1
                    self.counters.total_received += 1
                    self.counters.metrics_received += 1
                    self.counters.rejected_events += 1
                    reason = (
                        f"metric[{idx}]: " f"{norm_ts.error if norm_ts.utc_dt is None else 'non-finite metric_value'}"
                    )
                    errors.append(reason)
                    await self._quarantine_error(
                        source=source,
                        event_type="metric",
                        reason=reason,
                        correlation_id=corr_id,
                        raw_snippet={"metric_name": item.metric_name},
                    )
                    continue

                rec_id = item.source_record_id or f"{corr_id}:{idx}"
                metric_id = build_deterministic_id(
                    source,
                    rec_id,
                    item.metric_name,
                    str(norm_ts.raw_value),
                    str(val),
                )
                canonical = CanonicalMetricPoint(
                    metric_id=metric_id,
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=norm_ts.raw_value,
                    source_dataset=source,
                    source_file="live_api",
                    source_record_id=rec_id,
                    metric_name=item.metric_name,
                    metric_value=val,
                    metric_type=item.metric_type,
                    unit=item.unit,
                    service_name=item.service_name,
                    host=item.host,
                    resource_id=item.resource_id,
                    attributes=item.attributes,
                )
                pub, dup, _ = await self.ingest_canonical_record(
                    canonical,
                    source_type="live_http",
                    source=source,
                    correlation_id=corr_id,
                )
                if dup:
                    duplicates += 1
                elif pub:
                    accepted += 1
                    published_count += 1

        status_str: Literal["accepted", "partial", "rejected"] = "accepted"
        if rejected > 0 and accepted > 0:
            status_str = "partial"
        elif rejected > 0 and accepted == 0 and duplicates == 0:
            status_str = "rejected"

        return IngestionAckResponse(
            request_id=req_id,
            correlation_id=corr_id,
            status=status_str,
            received_count=len(items),
            accepted_count=accepted,
            duplicate_count=duplicates,
            rejected_count=rejected,
            published_count=published_count,
            quarantined_count=quarantined,
            transport_mode=self.publisher.transport_mode,
            errors=errors[:10],
        )

    async def ingest_traces(
        self,
        *,
        source: str,
        items: list[TraceIngestItem],
        correlation_id: str | None = None,
        request_id: str | None = None,
    ) -> IngestionAckResponse:
        """Validate, normalize, enrich, and publish a batch of distributed trace spans."""
        req_id = request_id or str(uuid.uuid4())
        corr_id = correlation_id or req_id
        accepted = 0
        duplicates = 0
        rejected = 0
        published_count = 0
        quarantined = 0
        errors: list[str] = []

        with INGESTION_REQUEST_DURATION.labels(signal="trace").time():
            for idx, item in enumerate(items):
                norm_ts = normalize_timestamp_utc(item.timestamp)
                dur = normalize_duration(item.duration)
                if norm_ts.utc_dt is None or dur is None:
                    rejected += 1
                    quarantined += 1
                    self.counters.total_received += 1
                    self.counters.traces_received += 1
                    self.counters.rejected_events += 1
                    reason = f"trace[{idx}]: " f"{norm_ts.error if norm_ts.utc_dt is None else 'invalid duration'}"
                    errors.append(reason)
                    await self._quarantine_error(
                        source=source,
                        event_type="trace",
                        reason=reason,
                        correlation_id=corr_id,
                        raw_snippet={"trace_id": item.trace_id, "span_id": item.span_id},
                    )
                    continue

                rec_id = item.source_record_id or f"{item.trace_id}:{item.span_id}"
                canonical = CanonicalTraceSpan(
                    trace_id=item.trace_id,
                    span_id=item.span_id,
                    parent_span_id=normalize_parent_span(item.parent_span_id),
                    timestamp=norm_ts.utc_dt,
                    raw_timestamp=norm_ts.raw_value,
                    duration=dur,
                    duration_unit=item.duration_unit,
                    service_name=item.service_name,
                    operation_name=item.operation_name,
                    status=item.status,
                    attributes=item.attributes,
                    source_dataset=source,
                    source_file="live_api",
                    source_record_id=rec_id,
                )
                pub, dup, _ = await self.ingest_canonical_record(
                    canonical,
                    source_type="live_http",
                    source=source,
                    correlation_id=corr_id,
                )
                if dup:
                    duplicates += 1
                elif pub:
                    accepted += 1
                    published_count += 1

        status_str: Literal["accepted", "partial", "rejected"] = "accepted"
        if rejected > 0 and accepted > 0:
            status_str = "partial"
        elif rejected > 0 and accepted == 0 and duplicates == 0:
            status_str = "rejected"

        return IngestionAckResponse(
            request_id=req_id,
            correlation_id=corr_id,
            status=status_str,
            received_count=len(items),
            accepted_count=accepted,
            duplicate_count=duplicates,
            rejected_count=rejected,
            published_count=published_count,
            quarantined_count=quarantined,
            transport_mode=self.publisher.transport_mode,
            errors=errors[:10],
        )

    def snapshot_stats(self, *, active_replays: int = 0) -> IngestionStatsResponse:
        """Return current cumulative pipeline metrics."""
        return IngestionStatsResponse(
            total_received=self.counters.total_received,
            logs_received=self.counters.logs_received,
            metrics_received=self.counters.metrics_received,
            traces_received=self.counters.traces_received,
            valid_events=self.counters.valid_events,
            invalid_events=self.counters.invalid_events,
            rejected_events=self.counters.rejected_events,
            duplicate_events=self.counters.duplicate_events,
            published_events=self.counters.published_events,
            consumed_events=self.counters.consumed_events,
            quarantined_events=self.counters.quarantined_events,
            consumer_retries=self.counters.consumer_retries,
            dlq_events=self.counters.dlq_events,
            active_replays=active_replays,
            transport_mode=self.publisher.transport_mode,
        )
