"""FastAPI REST endpoints for Phase 03 deterministic detection and correlation."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.config import DetectionRuleConfig
from app.detection.schemas.signal import DetectionSignal, DetectorType, SeverityLevel
from app.detection.services.detection_service import DetectionService
from app.telemetry.ingestion.auth import verify_ingestion_auth
from app.telemetry.schemas.envelope import TelemetryEnvelope

router = APIRouter(prefix="/api/v1/detection", tags=["detection"])


def get_detection_service(request: Request) -> DetectionService:
    """Retrieve lifecycle-managed DetectionService from FastAPI state."""
    return request.app.state.detection_service  # type: ignore[no-any-return]


@router.get("/health", summary="Detection engine health")
async def detection_health(
    service: Annotated[DetectionService, Depends(get_detection_service)],
) -> dict[str, object]:
    """Return deterministic detection engine readiness (independent of Ollama)."""
    return service.health()


@router.get("/statistics", summary="Detection and correlation statistics")
async def detection_statistics(
    service: Annotated[DetectionService, Depends(get_detection_service)],
) -> dict[str, object]:
    """Return cumulative detector and correlator counters."""
    st = service.engine.stats
    return {
        "events_processed": st.events_processed,
        "signals_emitted": st.signals_emitted,
        "candidates_published": st.candidates_published,
        "duplicate_candidates_suppressed": st.duplicate_candidates_suppressed,
        "detector_failures": st.detector_failures,
        "active_candidates": len([c for c in service.engine.list_candidates() if c.status in {"OPEN", "UPDATED"}]),
        "transport_mode": service.publisher.transport_mode,
    }


@router.get("/rules", response_model=list[DetectionRuleConfig], summary="List detection rules")
async def list_detection_rules(
    service: Annotated[DetectionService, Depends(get_detection_service)],
) -> list[DetectionRuleConfig]:
    """Return validated YAML configurations for all detection rules."""
    return service.engine.registry.rule_registry.list_configs()


@router.patch(
    "/rules/{rule_id}",
    response_model=DetectionRuleConfig,
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Enable or disable a rule safely",
)
async def toggle_detection_rule(
    rule_id: str,
    enabled: bool,
    service: Annotated[DetectionService, Depends(get_detection_service)],
) -> DetectionRuleConfig:
    """Controlled rule enable/disable toggle without exposing arbitrary config edits."""
    try:
        return service.engine.registry.rule_registry.set_enabled(rule_id, enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/signals", summary="List recent detection signals")
async def list_detection_signals(
    service: Annotated[DetectionService, Depends(get_detection_service)],
    severity: Annotated[SeverityLevel | None, Query()] = None,
    detector_type: Annotated[DetectorType | None, Query()] = None,
    service_name: str | None = Query(default=None),
    anomaly_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Filter and paginate recent DetectionSignals retained in bounded memory."""
    items: list[DetectionSignal] = service.engine.list_signals()
    if severity:
        items = [s for s in items if s.severity == severity]
    if detector_type:
        items = [s for s in items if s.detector_type == detector_type]
    if service_name:
        items = [s for s in items if s.service_name == service_name]
    if anomaly_type:
        items = [s for s in items if s.anomaly_type == anomaly_type]
    total = len(items)
    sliced = items[offset : offset + limit]
    return {"total": total, "count": len(sliced), "signals": [s.model_dump(mode="json") for s in sliced]}


@router.get("/candidates", summary="List correlated incident candidates")
async def list_detection_candidates(
    service: Annotated[DetectionService, Depends(get_detection_service)],
    severity: Annotated[SeverityLevel | None, Query()] = None,
    status: str | None = Query(default=None),
    service_name: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Filter and paginate CorrelatedIncidentCandidates."""
    items: list[CorrelatedIncidentCandidate] = service.engine.list_candidates()
    if severity:
        items = [c for c in items if c.severity == severity]
    if status:
        items = [c for c in items if c.status == status]
    if service_name:
        items = [c for c in items if service_name in c.affected_services]
    total = len(items)
    sliced = items[offset : offset + limit]
    return {
        "total": total,
        "count": len(sliced),
        "candidates": [c.model_dump(mode="json") for c in sliced],
    }


@router.post(
    "/evaluate-batch",
    dependencies=[Depends(verify_ingestion_auth)],
    summary="Run detection and correlation on a batch of TelemetryEnvelopes",
)
async def evaluate_telemetry_batch(
    envelopes: list[TelemetryEnvelope],
    service: Annotated[DetectionService, Depends(get_detection_service)],
) -> dict[str, int]:
    """Evaluate a bounded batch of TelemetryEnvelopes and publish signals/candidates."""
    if len(envelopes) > 1000:
        raise HTTPException(status_code=413, detail="Batch exceeds 1000 envelopes.")
    return await service.evaluate_and_publish(envelopes)
