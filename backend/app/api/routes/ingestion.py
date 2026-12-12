"""FastAPI routes for telemetry ingestion, OTLP ingestion, replay control, and Prometheus."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.telemetry.ingestion.auth import enforce_payload_limits, verify_ingestion_auth
from app.telemetry.messaging.circuit_breaker import CircuitOpenError
from app.telemetry.publishers.event_publisher import BackpressureError
from app.telemetry.schemas.ingestion_dto import (
    IngestionAckResponse,
    IngestionHealthResponse,
    IngestionStatsResponse,
    LogIngestBatchRequest,
    MetricIngestBatchRequest,
    ReplayStartRequest,
    ReplayStatusResponse,
    TraceIngestBatchRequest,
)
from app.telemetry.schemas.otlp_dto import (
    parse_otlp_logs_payload,
    parse_otlp_metrics_payload,
    parse_otlp_traces_payload,
)
from app.telemetry.services.telemetry_service import TelemetryService

router = APIRouter(tags=["ingestion"])


def get_telemetry_service(request: Request) -> TelemetryService:
    """Retrieve lifecycle-managed TelemetryService from application state."""
    return request.app.state.telemetry_service  # type: ignore[no-any-return]


def _enforce_rate_limit(request: Request, service: TelemetryService) -> str:
    client_host = request.client.host if request.client else "unknown"
    if not service.rate_limiter.check_and_record(client_host):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Ingestion rate limit exceeded.",
        )
    return request.headers.get("X-Request-ID") or str(uuid.uuid4())


@router.get("/metrics", include_in_schema=False)
async def prometheus_metrics() -> Response:
    """Expose low-cardinality Prometheus metrics."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@router.get(
    "/api/v1/ingestion/health",
    response_model=IngestionHealthResponse,
    summary="Ingestion gateway health",
)
async def ingestion_health(
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionHealthResponse:
    """Return ingestion gateway and NATS JetStream connectivity status."""
    return service.get_health()


@router.get(
    "/api/v1/ingestion/statistics",
    response_model=IngestionStatsResponse,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Ingestion gateway statistics",
)
async def ingestion_statistics(
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionStatsResponse:
    """Return cumulative ingestion, deduplication, quarantine, and replay counts."""
    return service.get_statistics()


@router.post(
    "/api/v1/ingest/logs",
    response_model=IngestionAckResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Ingest a batch of structured logs",
)
async def ingest_logs(
    body: LogIngestBatchRequest,
    request: Request,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionAckResponse:
    """Validate, normalize, enrich, and publish a batch of log events."""
    req_id = _enforce_rate_limit(request, service)
    if len(body.events) > service.settings.ingestion_max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Batch exceeds configured ingestion_max_batch_size.",
        )
    try:
        return await service.pipeline.ingest_logs(
            source=body.source,
            items=body.events,
            correlation_id=body.correlation_id,
            request_id=req_id,
        )
    except (BackpressureError, CircuitOpenError, OSError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Telemetry transport unavailable: {type(exc).__name__}",
        ) from exc


@router.post(
    "/api/v1/ingest/metrics",
    response_model=IngestionAckResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Ingest a batch of metrics",
)
async def ingest_metrics(
    body: MetricIngestBatchRequest,
    request: Request,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionAckResponse:
    """Validate, normalize, enrich, and publish a batch of metric points."""
    req_id = _enforce_rate_limit(request, service)
    try:
        return await service.pipeline.ingest_metrics(
            source=body.source,
            items=body.events,
            correlation_id=body.correlation_id,
            request_id=req_id,
        )
    except (BackpressureError, CircuitOpenError, OSError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Telemetry transport unavailable: {type(exc).__name__}",
        ) from exc


@router.post(
    "/api/v1/ingest/traces",
    response_model=IngestionAckResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Ingest a batch of distributed trace spans",
)
async def ingest_traces(
    body: TraceIngestBatchRequest,
    request: Request,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionAckResponse:
    """Validate, normalize, enrich, and publish a batch of distributed trace spans."""
    req_id = _enforce_rate_limit(request, service)
    try:
        return await service.pipeline.ingest_traces(
            source=body.source,
            items=body.events,
            correlation_id=body.correlation_id,
            request_id=req_id,
        )
    except (BackpressureError, CircuitOpenError, OSError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Telemetry transport unavailable: {type(exc).__name__}",
        ) from exc


@router.post(
    "/api/v1/ingest/otlp/{signal}",
    response_model=IngestionAckResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_ingestion_auth), Depends(enforce_payload_limits)],
    summary="Ingest OTLP/HTTP JSON logs, metrics, or traces",
)
async def ingest_otlp(
    signal: str,
    payload: dict[str, Any],
    request: Request,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> IngestionAckResponse:
    """Translate OTLP/HTTP JSON into canonical SentinelOps events and publish."""
    req_id = _enforce_rate_limit(request, service)
    try:
        if signal == "logs":
            log_items = parse_otlp_logs_payload(payload)
            if not log_items:
                raise HTTPException(status_code=400, detail="No valid OTLP logRecords found.")
            return await service.pipeline.ingest_logs(source="otlp_http", items=log_items, request_id=req_id)
        if signal == "metrics":
            metric_items = parse_otlp_metrics_payload(payload)
            if not metric_items:
                raise HTTPException(status_code=400, detail="No valid OTLP metric dataPoints found.")
            return await service.pipeline.ingest_metrics(source="otlp_http", items=metric_items, request_id=req_id)
        if signal == "traces":
            trace_items = parse_otlp_traces_payload(payload)
            if not trace_items:
                raise HTTPException(status_code=400, detail="No valid OTLP trace spans found.")
            return await service.pipeline.ingest_traces(source="otlp_http", items=trace_items, request_id=req_id)
    except (BackpressureError, CircuitOpenError, OSError, TimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Telemetry transport unavailable: {type(exc).__name__}",
        ) from exc
    raise HTTPException(status_code=400, detail=f"Unsupported OTLP signal: {signal}")


@router.post(
    "/api/v1/replay/start",
    response_model=ReplayStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Explicitly start a bounded historical dataset replay",
)
async def start_replay(
    body: ReplayStartRequest,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> ReplayStatusResponse:
    """Start controlled historical replay feeding the live ingestion pipeline."""
    try:
        return await service.replay_engine.start_replay(body)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/api/v1/replay/{run_id}",
    response_model=ReplayStatusResponse,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Get historical replay status",
)
async def get_replay_status(
    run_id: str,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> ReplayStatusResponse:
    """Return replay progress counters and status."""
    status_obj = service.replay_engine.get_status(run_id)
    if status_obj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Replay run not found.")
    return status_obj


@router.post(
    "/api/v1/replay/{run_id}/pause",
    response_model=ReplayStatusResponse,
    dependencies=[Depends(verify_ingestion_auth)],
)
async def pause_replay(
    run_id: str,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> ReplayStatusResponse:
    """Pause an active replay run."""
    res = service.replay_engine.pause(run_id)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Replay run not found.")
    return res


@router.post(
    "/api/v1/replay/{run_id}/resume",
    response_model=ReplayStatusResponse,
    dependencies=[Depends(verify_ingestion_auth)],
)
async def resume_replay(
    run_id: str,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> ReplayStatusResponse:
    """Resume a paused replay run."""
    res = service.replay_engine.resume(run_id)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Replay run not found.")
    return res


@router.post(
    "/api/v1/replay/{run_id}/stop",
    response_model=ReplayStatusResponse,
    dependencies=[Depends(verify_ingestion_auth)],
)
async def stop_replay(
    run_id: str,
    service: Annotated[TelemetryService, Depends(get_telemetry_service)],
) -> ReplayStatusResponse:
    """Stop a replay run gracefully."""
    res = await service.replay_engine.stop(run_id)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Replay run not found.")
    return res
