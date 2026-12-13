"""Durable Recovery Event Publisher supporting NATS JetStream & bounded in-memory fallback."""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from nats.js.api import RetentionPolicy, StorageType, StreamConfig
from nats.js.errors import NotFoundError

from app.telemetry.messaging.circuit_breaker import CircuitOpenError, retry_async
from app.telemetry.messaging.nats_client import NatsJetStreamManager

SUBJECT_RECOVERY_EVENTS = "recovery.events"


@dataclass(slots=True)
class RecoveryPublisherStats:
    """Counters for recovery event delivery and reconnect retries."""

    published: int = 0
    duplicates_skipped: int = 0
    failures: int = 0
    reconnects: int = 0


@dataclass(slots=True)
class RecoveryEventPublisher:
    """Publishes structured Phase 07 recovery decisions with Nats-Msg-Id deduplication & circuit breaker."""

    nats_manager: NatsJetStreamManager | None = None
    stream_name: str = "SENTINELOPS_RECOVERY"
    fallback_buffer: list[dict[str, Any]] = field(default_factory=list)
    stats: RecoveryPublisherStats = field(default_factory=RecoveryPublisherStats)
    _stream_ready: bool = False

    async def ensure_stream(self) -> None:
        if self.nats_manager is None:
            return
        if not self.nats_manager.is_connected:
            await self.nats_manager.connect()
            self.stats.reconnects += 1
        if self._stream_ready:
            return
        cfg = StreamConfig(
            name=self.stream_name,
            subjects=[SUBJECT_RECOVERY_EVENTS],
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=64 * 1024 * 1024,
            duplicate_window=120.0,
        )
        try:
            await self.nats_manager.jetstream.stream_info(self.stream_name)
        except NotFoundError:
            await self.nats_manager.jetstream.add_stream(cfg)
        self._stream_ready = True

    async def publish_recovery_event(
        self,
        *,
        verification_id: str,
        incident_id: str,
        status: str,
        reason: str,
        payload: dict[str, Any],
    ) -> bool:
        """Publish recovery outcome idempotently to NATS JetStream or bounded local buffer."""
        event = {
            "verification_id": verification_id,
            "incident_id": incident_id,
            "status": status,
            "reason": reason,
            "published_at": datetime.now(UTC).isoformat(),
            **payload,
        }
        if self.nats_manager is None:
            self.fallback_buffer.append(event)
            if len(self.fallback_buffer) > 1000:
                self.fallback_buffer.pop(0)
            self.stats.published += 1
            return True

        if not self.nats_manager.breaker.allow_request():
            self.stats.failures += 1
            raise CircuitOpenError("Recovery NATS circuit breaker is open")

        raw = json.dumps(event, sort_keys=True).encode("utf-8")
        msg_id = f"recovery-{verification_id}-{status}"

        async def _send() -> Any:
            await self.ensure_stream()
            assert self.nats_manager is not None
            return await self.nats_manager.jetstream.publish(
                SUBJECT_RECOVERY_EVENTS,
                raw,
                headers={"Nats-Msg-Id": msg_id},
                timeout=self.nats_manager.connect_timeout_s,
            )

        try:
            ack = await retry_async(_send, max_attempts=3, base_delay_s=0.05)
            self.nats_manager.breaker.record_success()
            if bool(getattr(ack, "duplicate", False)):
                self.stats.duplicates_skipped += 1
                return False
            self.stats.published += 1
            return True
        except Exception:
            self.nats_manager.breaker.record_failure()
            self.stats.failures += 1
            raise
