"""Durable NATS JetStream consumer converting detection.candidates into incidents."""

import json
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime

from nats.errors import TimeoutError as NatsTimeoutError
from nats.js.api import AckPolicy, ConsumerConfig, DeliverPolicy, RetentionPolicy, StorageType, StreamConfig
from nats.js.errors import NotFoundError
from pydantic import ValidationError

from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.services.detection_publisher import (
    DETECTION_STREAM_NAME,
    SUBJECT_DETECTION_CANDIDATES,
)
from app.incidents.incident_service import DatabaseUnavailableError, IncidentService
from app.telemetry.messaging.nats_client import NatsJetStreamManager

SUBJECT_INCIDENT_ERRORS = "incidents.errors"


@dataclass(slots=True)
class CandidateConsumerStats:
    """Counters tracking NATS candidate consumption and fault handling."""

    consumed: int = 0
    processed: int = 0
    duplicates_suppressed: int = 0
    retries: int = 0
    dlq_quarantined: int = 0


class IncidentCandidateConsumer:
    """Pull-based durable JetStream consumer reading Phase 03 detection.candidates."""

    def __init__(
        self,
        *,
        nats_manager: NatsJetStreamManager,
        incident_service: IncidentService,
        durable_name: str = "sentinelops-incident-manager",
        dlq_stream_name: str = "SENTINELOPS_INCIDENTS_DLQ",
        max_deliver: int = 3,
        ack_wait_s: float = 15.0,
        deliver_policy: DeliverPolicy = DeliverPolicy.ALL,
        opt_start_seq: int | None = None,
    ) -> None:
        self.nats_manager = nats_manager
        self.incident_service = incident_service
        self.durable_name = durable_name
        self.dlq_stream_name = dlq_stream_name
        self.max_deliver = max_deliver
        self.ack_wait_s = ack_wait_s
        self.deliver_policy = deliver_policy
        self.opt_start_seq = opt_start_seq
        self.stats = CandidateConsumerStats()
        self._sub: object | None = None
        self._streams_ready = False

    async def ensure_streams(self) -> None:
        """Ensure detection source stream and incident DLQ stream both exist."""
        if self._streams_ready:
            return
        if not self.nats_manager.is_connected:
            await self.nats_manager.connect()
        det_cfg = StreamConfig(
            name=DETECTION_STREAM_NAME,
            subjects=["detection.signals", SUBJECT_DETECTION_CANDIDATES, "detection.errors"],
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=128 * 1024 * 1024,
            duplicate_window=120.0,
        )
        try:
            await self.nats_manager.jetstream.stream_info(DETECTION_STREAM_NAME)
        except NotFoundError:
            await self.nats_manager.jetstream.add_stream(det_cfg)

        dlq_cfg = StreamConfig(
            name=self.dlq_stream_name,
            subjects=[SUBJECT_INCIDENT_ERRORS],
            retention=RetentionPolicy.LIMITS,
            storage=StorageType.FILE,
            max_bytes=64 * 1024 * 1024,
        )
        try:
            await self.nats_manager.jetstream.stream_info(self.dlq_stream_name)
        except NotFoundError:
            await self.nats_manager.jetstream.add_stream(dlq_cfg)
        self._streams_ready = True

    async def _ensure_sub(self) -> object:
        if self._sub is not None:
            return self._sub
        await self.ensure_streams()
        cfg = ConsumerConfig(
            durable_name=self.durable_name,
            ack_policy=AckPolicy.EXPLICIT,
            max_deliver=self.max_deliver,
            ack_wait=self.ack_wait_s,
            deliver_policy=self.deliver_policy,
            opt_start_seq=self.opt_start_seq,
            filter_subject=SUBJECT_DETECTION_CANDIDATES,
        )
        self._sub = await self.nats_manager.jetstream.pull_subscribe(
            SUBJECT_DETECTION_CANDIDATES,
            durable=self.durable_name,
            stream=DETECTION_STREAM_NAME,
            config=cfg,
        )
        return self._sub

    async def _send_dlq(self, reason: str, raw_preview: str) -> None:
        payload = json.dumps(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "source": "incident_candidate_consumer",
                "reason": reason,
                "raw_preview": raw_preview[:500],
            }
        ).encode("utf-8")
        await self.nats_manager.jetstream.publish(SUBJECT_INCIDENT_ERRORS, payload)

    async def process_once(self, *, batch_size: int = 50, timeout_s: float = 0.5) -> int:
        """Consume up to ``batch_size`` detection candidates cleanly."""
        sub = await self._ensure_sub()
        try:
            msgs = await sub.fetch(batch=batch_size, timeout=timeout_s)  # type: ignore[attr-defined]
        except NatsTimeoutError:
            return 0

        handled = 0
        for msg in msgs:
            handled += 1
            self.stats.consumed += 1
            num_delivered = getattr(getattr(msg, "metadata", None), "num_delivered", 1) or 1
            raw_text = msg.data.decode("utf-8", errors="replace")
            try:
                candidate = CorrelatedIncidentCandidate.model_validate_json(raw_text)
            except ValidationError as exc:
                self.stats.dlq_quarantined += 1
                await self._send_dlq(f"Malformed CorrelatedIncidentCandidate: {exc}", raw_text)
                await msg.term()
                continue

            try:
                res = self.incident_service.process_candidate(candidate, actor="nats-candidate-consumer")
                self.stats.processed += 1
                if res.action == "duplicate_suppressed":
                    self.stats.duplicates_suppressed += 1
                await msg.ack()
            except DatabaseUnavailableError as exc:
                if num_delivered >= self.max_deliver:
                    self.stats.dlq_quarantined += 1
                    await self._send_dlq(f"DB retries exhausted ({self.max_deliver}): {exc}", raw_text)
                    await msg.term()
                else:
                    self.stats.retries += 1
                    await msg.nak(delay=min(5, num_delivered))
            except Exception as exc:
                self.stats.dlq_quarantined += 1
                await self._send_dlq(f"Unhandled error processing {candidate.candidate_id}: {exc}", raw_text)
                await msg.term()
        return handled

    async def close(self) -> None:
        if self._sub is not None:
            with suppress(Exception):
                await self._sub.unsubscribe()  # type: ignore[attr-defined]
            self._sub = None
