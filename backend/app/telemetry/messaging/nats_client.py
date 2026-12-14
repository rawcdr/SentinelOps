"""Async NATS JetStream connection, stream provisioning, and durable publishing."""

import asyncio
from contextlib import suppress
from datetime import UTC, datetime
from typing import Any

import nats
from nats.aio.client import Client as NatsClient
from nats.js import JetStreamContext
from nats.js.api import RetentionPolicy, StorageType, StreamConfig
from nats.js.errors import NotFoundError

from app.telemetry.messaging.circuit_breaker import CircuitBreaker, CircuitOpenError, retry_async
from app.telemetry.messaging.subjects import SUBJECT_ERRORS, SUBJECT_FOR_EVENT_TYPE, TELEMETRY_SUBJECTS
from app.telemetry.schemas.envelope import TelemetryEnvelope
from app.telemetry.schemas.ingestion_dto import IngestedErrorRecord


class NatsJetStreamManager:
    """Manages NATS JetStream lifecycle, streams, idempotent publishing, and DLQ routing."""

    def __init__(
        self,
        *,
        nats_url: str,
        stream_name: str = "SENTINELOPS_TELEMETRY",
        dlq_stream_name: str = "SENTINELOPS_TELEMETRY_DLQ",
        connect_timeout_s: float = 3.0,
    ) -> None:
        self.nats_url = nats_url
        self.stream_name = stream_name
        self.dlq_stream_name = dlq_stream_name
        self.connect_timeout_s = connect_timeout_s
        self._nc: NatsClient | None = None
        self._js: JetStreamContext | None = None
        self.breaker = CircuitBreaker(failure_threshold=5, recovery_timeout_s=10.0)

    @property
    def is_connected(self) -> bool:
        """Return True if an active NATS connection is open."""
        return self._nc is not None and bool(self._nc.is_connected)

    @property
    def jetstream(self) -> JetStreamContext:
        """Return initialized JetStreamContext or raise RuntimeError."""
        if self._js is None:
            raise RuntimeError("NATS JetStream is not connected")
        return self._js

    async def connect(self) -> None:
        """Connect to NATS server and provision JetStream streams."""
        if self.is_connected:
            return
        if not self.breaker.allow_request():
            raise CircuitOpenError("NATS circuit breaker is open")
        # Clear stale disconnected client handle before reconnecting
        if self._nc is not None and not self._nc.is_connected:
            await self.close()
        try:
            self._nc = await nats.connect(
                servers=[self.nats_url],
                connect_timeout=self.connect_timeout_s,
                reconnect_time_wait=min(self.connect_timeout_s, 0.5),
                max_reconnect_attempts=2,
                allow_reconnect=True,
            )
            self._js = self._nc.jetstream()
            await self.ensure_streams()
            self.breaker.record_success()
        except Exception:
            self.breaker.record_failure()
            await self.close()
            raise

    async def ensure_streams(self) -> None:
        """Create or verify durable primary telemetry and DLQ error streams."""
        js = self.jetstream
        primary_cfg = StreamConfig(
            name=self.stream_name,
            subjects=list(TELEMETRY_SUBJECTS),
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=256 * 1024 * 1024,
            duplicate_window=120.0,
        )
        dlq_cfg = StreamConfig(
            name=self.dlq_stream_name,
            subjects=[SUBJECT_ERRORS],
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=64 * 1024 * 1024,
            duplicate_window=120.0,
        )
        for cfg in (primary_cfg, dlq_cfg):
            assert cfg.name is not None
            try:
                await js.stream_info(cfg.name)
                await js.update_stream(cfg)
            except NotFoundError:
                await js.add_stream(cfg)

    async def publish_envelope(self, envelope: TelemetryEnvelope) -> bool:
        """Publish a TelemetryEnvelope with Nats-Msg-Id deduplication. Returns True if non-duplicate."""
        if not self.breaker.allow_request():
            raise CircuitOpenError("NATS circuit breaker is open")
        subject = SUBJECT_FOR_EVENT_TYPE[envelope.event_type]
        payload = envelope.model_dump_json().encode("utf-8")

        async def _send() -> Any:
            if not self.is_connected:
                await self.connect()
            return await self.jetstream.publish(
                subject,
                payload,
                headers={"Nats-Msg-Id": envelope.event_id},
                timeout=self.connect_timeout_s,
            )

        try:
            ack = await retry_async(_send, max_attempts=3, base_delay_s=0.05)
            self.breaker.record_success()
            return not bool(getattr(ack, "duplicate", False))
        except Exception:
            self.breaker.record_failure()
            raise

    async def publish_error(self, error_record: IngestedErrorRecord) -> None:
        """Route a malformed or failed ingestion record to telemetry.ingestion.errors."""
        envelope = TelemetryEnvelope(
            event_id=error_record.error_id,
            event_type="ingestion_error",
            occurred_at=error_record.occurred_at,
            ingested_at=datetime.now(UTC),
            source=error_record.source,
            correlation_id=error_record.correlation_id or error_record.error_id,
            replay_run_id=error_record.replay_run_id,
            payload=error_record.model_dump(mode="json"),
        )
        await self.publish_envelope(envelope)

    async def stream_summary(self) -> dict[str, Any]:
        """Return message and byte statistics for provisioned JetStream streams."""
        if not self.is_connected:
            return {"connected": False}
        info_primary = await self.jetstream.stream_info(self.stream_name)
        info_dlq = await self.jetstream.stream_info(self.dlq_stream_name)
        return {
            "connected": True,
            "primary_stream": {
                "name": self.stream_name,
                "messages": info_primary.state.messages,
                "bytes": info_primary.state.bytes,
            },
            "dlq_stream": {
                "name": self.dlq_stream_name,
                "messages": info_dlq.state.messages,
                "bytes": info_dlq.state.bytes,
            },
        }

    async def close(self) -> None:
        """Drain briefly and close the NATS client gracefully."""
        if self._nc is not None:
            try:
                if self._nc.is_connected:
                    await asyncio.wait_for(self._nc.drain(), timeout=1.0)
            except Exception:
                with suppress(Exception):
                    await self._nc.close()
        self._nc = None
        self._js = None
