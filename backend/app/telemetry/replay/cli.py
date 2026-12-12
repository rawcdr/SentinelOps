"""CLI entry point for controlled historical telemetry replay."""

import argparse
import asyncio
import json

from app.config.settings import Settings
from app.data.registry.dataset_registry import DatasetRegistry
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.ingestion.pipeline import IngestionPipeline
from app.telemetry.messaging.nats_client import NatsJetStreamManager
from app.telemetry.publishers.event_publisher import (
    EventPublisher,
    InMemoryEventPublisher,
    NatsEventPublisher,
)
from app.telemetry.replay.engine import HistoricalReplayEngine
from app.telemetry.schemas.ingestion_dto import ReplayStartRequest


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for ``sentinelops replay``."""
    parser = argparse.ArgumentParser(prog="sentinelops", description="SentinelOps CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    rep = sub.add_parser("replay", help="Replay a historical dataset through ingestion")
    rep.add_argument("--dataset", required=True, help="Registered dataset_id (e.g. rcaeval_re2)")
    rep.add_argument(
        "--modality",
        required=True,
        choices=["logs", "metrics", "traces", "incidents"],
        help="Target telemetry modality",
    )
    rep.add_argument("--case", default=None, help="Optional case or scenario ID")
    rep.add_argument("--limit", type=int, default=100, help="Maximum records to replay")
    rep.add_argument("--batch-size", type=int, default=50, help="Batch pacing size")
    rep.add_argument("--rate-limit", type=float, default=200.0, help="Target records/sec")
    rep.add_argument(
        "--playback-mode",
        choices=["accelerated", "preserve_timestamps"],
        default="accelerated",
    )
    rep.add_argument(
        "--in-memory",
        action="store_true",
        help="Use in-memory fallback publisher instead of connecting to NATS JetStream",
    )
    return parser


async def _run_cli(args: argparse.Namespace) -> dict[str, object]:
    settings = Settings()
    publisher: EventPublisher
    if args.in_memory or not settings.nats_enabled:
        publisher = InMemoryEventPublisher(
            max_buffer_size=settings.in_memory_buffer_limit,
            dedup_window_size=settings.idempotency_cache_size,
        )
    else:
        mgr = NatsJetStreamManager(
            nats_url=settings.nats_url,
            stream_name=settings.nats_stream_name,
            dlq_stream_name=settings.nats_dlq_stream_name,
            connect_timeout_s=settings.nats_connect_timeout_s,
        )
        await mgr.connect()
        publisher = NatsEventPublisher(mgr)

    try:
        pipeline = IngestionPipeline(
            publisher=publisher,
            enricher=DeterministicEventEnricher(environment=settings.app_env),
        )
        engine = HistoricalReplayEngine(
            registry=DatasetRegistry(settings.resolved_peripherals_dir),
            pipeline=pipeline,
            max_rate_rps=settings.replay_max_rate_rps,
        )
        req = ReplayStartRequest(
            dataset_id=args.dataset,
            modality=args.modality,
            case_id=args.case,
            limit=args.limit,
            batch_size=args.batch_size,
            rate_limit_rps=args.rate_limit,
            playback_mode=args.playback_mode,
        )
        res = await engine.run_blocking(req)
        return res.model_dump(mode="json")
    finally:
        await publisher.close()


def main(argv: list[str] | None = None) -> int:
    """CLI main entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "replay":
        result = asyncio.run(_run_cli(args))
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
