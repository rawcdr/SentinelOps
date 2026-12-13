"""Read-only Phase 08 frontend-facing endpoints for principal inspection, platform health & telemetry."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, Query, Request
from prometheus_client import REGISTRY
from sqlalchemy import select

from app.config.settings import Settings, get_settings
from app.database.session import transaction_scope
from app.detection.services.detection_service import DetectionService
from app.incidents.incident_service import IncidentService
from app.incidents.models import EvidenceRecord
from app.investigations.service import InvestigationService
from app.recovery.service import RecoveryVerificationService
from app.remediation.auth import AuthenticatedPrincipal, authenticate_remediation_actor
from app.remediation.service import RemediationService
from app.telemetry.services.telemetry_service import TelemetryService

router = APIRouter(prefix="/api/v1", tags=["observability"])


async def _probe_http(url: str, *, timeout_s: float = 0.6) -> tuple[str, str]:
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            resp = await client.get(url)
            if 200 <= resp.status_code < 400:
                return "healthy", f"HTTP {resp.status_code}"
            return "degraded", f"HTTP {resp.status_code}"
    except Exception as exc:
        return "unavailable", type(exc).__name__


@router.get("/auth/me", summary="Resolve authenticated server-side remediation/recovery principal")
async def get_current_principal(
    principal: Annotated[AuthenticatedPrincipal, Depends(authenticate_remediation_actor)],
) -> dict[str, Any]:
    """Return authoritative server-verified identity, role, and disjoint permission set."""
    return {
        "actor_id": principal.actor_id,
        "role": principal.role,
        "permissions": sorted(principal.permissions),
        "auth_source": principal.auth_source,
    }


@router.get("/platform/health", summary="Unified platform & observability stack health snapshot")
async def platform_health(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Probe FastAPI, PostgreSQL, NATS, Ollama, Prometheus, Loki, Tempo, OTel Collector & subsystems."""
    tel_svc: TelemetryService = request.app.state.telemetry_service
    det_svc: DetectionService = request.app.state.detection_service
    inc_svc: IncidentService = request.app.state.incident_service
    inv_svc: InvestigationService = request.app.state.investigation_service
    rem_svc: RemediationService = request.app.state.remediation_service
    rec_svc: RecoveryVerificationService = request.app.state.recovery_service

    tel_health = tel_svc.get_health()
    tel_stats = tel_svc.get_statistics()
    det_health = det_svc.health()
    inc_health = inc_svc.health()
    inv_stats = inv_svc.statistics()
    rem_stats = rem_svc.get_statistics()
    rec_health = rec_svc.get_health()

    ollama_state, ollama_detail = await _probe_http(f"{settings.ollama_base_url.rstrip('/')}/api/tags")
    prom_state, prom_detail = await _probe_http(f"{settings.prometheus_base_url.rstrip('/')}/-/healthy")
    loki_state, loki_detail = await _probe_http(f"{settings.loki_base_url.rstrip('/')}/ready")
    tempo_state, tempo_detail = await _probe_http(f"{settings.tempo_base_url.rstrip('/')}/ready")
    otel_state, otel_detail = await _probe_http(f"{settings.otel_health_url.rstrip('/')}/")

    nats_status = (
        "healthy" if tel_health.nats_connected else ("not_configured" if not settings.nats_enabled else "unavailable")
    )
    pg_status = "healthy" if inc_health.get("database_reachable") else "unavailable"

    components = [
        {
            "component": "FastAPI Backend",
            "category": "core",
            "status": "healthy",
            "detail": f"v{settings.app_version} ({settings.app_env})",
        },
        {
            "component": "PostgreSQL",
            "category": "core",
            "status": pg_status,
            "detail": "Connected" if pg_status == "healthy" else "Database unreachable",
        },
        {
            "component": "NATS JetStream",
            "category": "messaging",
            "status": nats_status,
            "detail": f"Mode: {tel_health.transport_mode}",
        },
        {
            "component": "Ollama LLM",
            "category": "ai",
            "status": ollama_state,
            "detail": f"{settings.ollama_model} ({ollama_detail}) — non-blocking for ingestion/detection",
        },
        {
            "component": "Prometheus",
            "category": "observability",
            "status": prom_state,
            "detail": prom_detail,
        },
        {
            "component": "Grafana Loki",
            "category": "observability",
            "status": loki_state,
            "detail": loki_detail,
        },
        {
            "component": "Grafana Tempo",
            "category": "observability",
            "status": tempo_state,
            "detail": tempo_detail,
        },
        {
            "component": "OTel Collector",
            "category": "observability",
            "status": otel_state,
            "detail": otel_detail,
        },
        {
            "component": "Detection Engine",
            "category": "subsystem",
            "status": "healthy" if det_health.get("status") == "ok" else "degraded",
            "detail": f"{det_health.get('enabled_rules', 0)} rules active; Ollama NOT_REQUIRED",
        },
        {
            "component": "Investigation Subsystem",
            "category": "subsystem",
            "status": "healthy" if pg_status == "healthy" and ollama_state == "healthy" else "degraded",
            "detail": f"{inv_stats.get('total_investigations', 0)} investigations; model={inv_stats.get('model')}",
        },
        {
            "component": "Remediation Subsystem",
            "category": "subsystem",
            "status": "healthy" if pg_status == "healthy" else "degraded",
            "detail": f"{rem_stats.total_plans} plans stored; server-side RBAC active",
        },
        {
            "component": "Recovery Subsystem",
            "category": "subsystem",
            "status": "healthy" if rec_health.get("status") == "ok" else "degraded",
            "detail": "Deterministic verifier; Ollama NOT_REQUIRED",
        },
        {
            "component": "Background Workers",
            "category": "subsystem",
            "status": "healthy" if tel_stats.dlq_events == 0 else "degraded",
            "detail": (
                f"Active replays: {tel_stats.active_replays}, "
                f"published: {tel_stats.published_events}, dlq: {tel_stats.dlq_events}"
            ),
        },
    ]
    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "isolation_note": "Ollama unavailability never blocks telemetry ingestion, detection, or recovery checks.",
        "components": components,
        "ingestion_health": tel_health.model_dump(mode="json"),
        "detection_health": det_health,
        "incident_health": inc_health,
        "recovery_health": rec_health,
    }


def _extract_local_prometheus_series() -> list[dict[str, Any]]:
    """Read genuine current in-process Prometheus counters/gauges without fabricating data."""
    items: list[dict[str, Any]] = []
    for metric in REGISTRY.collect():
        if not metric.name.startswith("sentinelops_"):
            continue
        for sample in metric.samples:
            if sample.name.endswith("_created"):
                continue
            items.append(
                {
                    "metric_name": sample.name,
                    "labels": dict(sample.labels),
                    "value": round(float(sample.value), 6),
                    "type": metric.type,
                }
            )
    return items[:120]


@router.get("/telemetry/overview", summary="Telemetry backend availability and in-process Prometheus metrics")
async def telemetry_overview(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    tel_svc: TelemetryService = request.app.state.telemetry_service
    prom_state, _ = await _probe_http(f"{settings.prometheus_base_url.rstrip('/')}/-/healthy")
    loki_state, _ = await _probe_http(f"{settings.loki_base_url.rstrip('/')}/ready")
    tempo_state, _ = await _probe_http(f"{settings.tempo_base_url.rstrip('/')}/ready")
    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "sources": {
            "prometheus": prom_state,
            "loki": loki_state,
            "tempo": tempo_state,
            "backend_registry": "available",
        },
        "ingestion_stats": tel_svc.get_statistics().model_dump(mode="json"),
        "backend_metrics": _extract_local_prometheus_series(),
    }


@router.get("/telemetry/metrics", summary="Bounded metric samples from stored evidence & backend registry")
async def query_telemetry_metrics(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    service_name: str | None = Query(default=None),
    metric_name: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    inc_svc: IncidentService = request.app.state.incident_service
    prom_state, _ = await _probe_http(f"{settings.prometheus_base_url.rstrip('/')}/-/healthy")
    records: list[dict[str, Any]] = []
    with transaction_scope(inc_svc.session_factory) as session:
        stmt = select(EvidenceRecord).where(
            EvidenceRecord.evidence_type.in_(["metric", "metric_anomaly", "detection_signal"])
        )
        if service_name:
            stmt = stmt.where(EvidenceRecord.service_name == service_name)
        rows = list(session.scalars(stmt.order_by(EvidenceRecord.timestamp.desc()).limit(limit * 2)).all())
        for row in rows:
            payload = dict(row.structured_payload or {})
            m_name = str(payload.get("metric_name") or payload.get("anomaly_type") or row.evidence_type)
            if metric_name and metric_name.lower() not in m_name.lower():
                continue
            val = (
                payload.get("metric_value")
                if payload.get("metric_value") is not None
                else payload.get("observed_value")
            )
            records.append(
                {
                    "id": row.id,
                    "timestamp": row.timestamp.isoformat(),
                    "service_name": row.service_name,
                    "metric_name": m_name,
                    "value": val,
                    "unit": payload.get("unit", ""),
                    "source": row.source_event_id or "postgresql_evidence",
                }
            )
            if len(records) >= limit:
                break
    return {
        "prometheus_status": prom_state,
        "source_mode": "postgresql_evidence"
        if records
        else ("live_prometheus" if prom_state == "healthy" else "unavailable"),
        "count": len(records),
        "samples": records,
        "backend_metrics": _extract_local_prometheus_series(),
    }


@router.get("/telemetry/logs", summary="Bounded searchable logs from Loki or stored log evidence")
async def query_telemetry_logs(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    service_name: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    loki_state, _ = await _probe_http(f"{settings.loki_base_url.rstrip('/')}/ready")
    logs: list[dict[str, Any]] = []
    source_mode = "unavailable"

    if loki_state == "healthy":
        selector = f'{{service_name="{service_name}"}}' if service_name else '{job=~".+"}'
        end_ns = int(datetime.now(UTC).timestamp() * 1e9)
        start_ns = int((datetime.now(UTC) - timedelta(hours=1)).timestamp() * 1e9)
        try:
            async with httpx.AsyncClient(timeout=1.0) as client:
                resp = await client.get(
                    f"{settings.loki_base_url.rstrip('/')}/loki/api/v1/query_range",
                    params={"query": selector, "limit": limit, "start": start_ns, "end": end_ns},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {}).get("result", [])
                    for stream in data:
                        labels = stream.get("stream", {})
                        for ts_ns, line in stream.get("values", []):
                            if search and search.lower() not in line.lower():
                                continue
                            sev = str(labels.get("severity") or labels.get("level") or "INFO").upper()
                            if severity and sev != severity.upper():
                                continue
                            logs.append(
                                {
                                    "id": f"loki-{ts_ns}",
                                    "timestamp": datetime.fromtimestamp(int(ts_ns) / 1e9, tz=UTC).isoformat(),
                                    "service_name": labels.get("service_name", labels.get("job", "unknown")),
                                    "severity": sev,
                                    "message": line,
                                    "source": "loki",
                                }
                            )
                    if logs:
                        source_mode = "loki"
        except Exception:
            pass

    if not logs:
        inc_svc: IncidentService = request.app.state.incident_service
        with transaction_scope(inc_svc.session_factory) as session:
            stmt = select(EvidenceRecord).where(
                EvidenceRecord.evidence_type.in_(["log", "log_anomaly", "detection_signal"])
            )
            if service_name:
                stmt = stmt.where(EvidenceRecord.service_name == service_name)
            rows = list(session.scalars(stmt.order_by(EvidenceRecord.timestamp.desc()).limit(limit * 2)).all())
            for row in rows:
                payload = dict(row.structured_payload or {})
                msg = str(payload.get("message") or payload.get("explanation") or row.summary)
                sev = str(payload.get("severity") or "UNKNOWN").upper()
                if severity and sev != severity.upper():
                    continue
                if search and search.lower() not in msg.lower():
                    continue
                logs.append(
                    {
                        "id": row.id,
                        "timestamp": row.timestamp.isoformat(),
                        "service_name": row.service_name,
                        "severity": sev,
                        "message": msg,
                        "source": row.source_event_id or "postgresql_evidence",
                    }
                )
                if len(logs) >= limit:
                    break
        if logs:
            source_mode = "postgresql_evidence"

    return {"loki_status": loki_state, "source_mode": source_mode, "count": len(logs), "logs": logs[:limit]}


@router.get("/telemetry/traces", summary="Bounded distributed traces from Tempo or stored trace evidence")
async def query_telemetry_traces(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    service_name: str | None = Query(default=None),
    trace_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    tempo_state, _ = await _probe_http(f"{settings.tempo_base_url.rstrip('/')}/ready")
    traces: list[dict[str, Any]] = []
    source_mode = "unavailable"

    if tempo_state == "healthy":
        try:
            async with httpx.AsyncClient(timeout=1.0) as client:
                url = (
                    f"{settings.tempo_base_url.rstrip('/')}/api/traces/{trace_id}"
                    if trace_id
                    else f"{settings.tempo_base_url.rstrip('/')}/api/search"
                )
                params = None if trace_id else {"limit": limit}
                resp = await client.get(url, params=params)
                if resp.status_code == 200:
                    raw = resp.json()
                    for item in raw.get("traces", []):
                        traces.append(
                            {
                                "trace_id": item.get("traceID", ""),
                                "span_id": item.get("rootTraceName", "root"),
                                "parent_span_id": None,
                                "service_name": item.get("rootServiceName", "unknown"),
                                "operation_name": item.get("rootTraceName", "operation"),
                                "duration_ms": item.get("durationMs"),
                                "status": "OK",
                                "timestamp": datetime.now(UTC).isoformat(),
                                "source": "tempo",
                            }
                        )
                    if traces:
                        source_mode = "tempo"
        except Exception:
            pass

    if not traces:
        inc_svc: IncidentService = request.app.state.incident_service
        with transaction_scope(inc_svc.session_factory) as session:
            stmt = select(EvidenceRecord).where(
                EvidenceRecord.evidence_type.in_(["trace", "trace_anomaly", "detection_signal"])
            )
            if service_name:
                stmt = stmt.where(EvidenceRecord.service_name == service_name)
            rows = list(session.scalars(stmt.order_by(EvidenceRecord.timestamp.desc()).limit(limit * 2)).all())
            for row in rows:
                payload = dict(row.structured_payload or {})
                meta = dict(payload.get("metadata") or {})
                tid = str(payload.get("trace_id") or meta.get("trace_id") or "")
                if trace_id and trace_id not in tid:
                    continue
                if not tid and payload.get("anomaly_type") != "trace_slow_span":
                    continue
                traces.append(
                    {
                        "trace_id": tid or row.id,
                        "span_id": str(payload.get("span_id") or row.id[:12]),
                        "parent_span_id": payload.get("parent_span_id"),
                        "service_name": row.service_name,
                        "operation_name": str(payload.get("operation_name") or payload.get("anomaly_type") or "span"),
                        "duration_ms": payload.get("duration_ms") or payload.get("observed_value"),
                        "status": str(payload.get("status") or ("ERROR" if "error" in row.summary.lower() else "OK")),
                        "timestamp": row.timestamp.isoformat(),
                        "source": row.source_event_id or "postgresql_evidence",
                    }
                )
                if len(traces) >= limit:
                    break
        if traces:
            source_mode = "postgresql_evidence"

    return {"tempo_status": tempo_state, "source_mode": source_mode, "count": len(traces), "traces": traces[:limit]}
