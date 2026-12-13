"""FastAPI application factory and ASGI entrypoint."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import api_router
from app.config.settings import Settings, get_settings
from app.core.logging import configure_logging
from app.detection.services.detection_service import DetectionService
from app.incidents.incident_service import IncidentService
from app.investigations.service import InvestigationService
from app.recovery.publisher import RecoveryEventPublisher
from app.recovery.service import RecoveryVerificationService
from app.remediation.service import RemediationService
from app.telemetry.services.telemetry_service import TelemetryService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage application startup and graceful shutdown lifecycle."""
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    telemetry_service: TelemetryService = app.state.telemetry_service
    await telemetry_service.startup()
    incident_service: IncidentService = app.state.incident_service
    incident_service.initialize_schema_and_seed()
    remediation_service: RemediationService = app.state.remediation_service
    try:
        yield
    finally:
        with suppress(Exception):
            await telemetry_service.shutdown()
        with suppress(Exception):
            remediation_service.shutdown()
        with suppress(Exception):
            incident_service.engine.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the SentinelOps FastAPI application."""
    resolved_settings = settings or get_settings()

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=(
            "Autonomous SRE Incident Commander — Detection, Investigation, " "Controlled Remediation & Recovery API"
        ),
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    telemetry_service = TelemetryService(resolved_settings)
    application.state.telemetry_service = telemetry_service
    application.state.detection_service = DetectionService(
        resolved_settings,
        nats_manager=telemetry_service.nats_manager,
    )
    incident_service = IncidentService(resolved_settings)
    application.state.incident_service = incident_service
    application.state.investigation_service = InvestigationService(
        resolved_settings,
        incident_service=incident_service,
    )
    application.state.remediation_service = RemediationService(
        resolved_settings,
        incident_service=incident_service,
    )
    recovery_publisher = RecoveryEventPublisher(
        nats_manager=telemetry_service.nats_manager if resolved_settings.nats_enabled else None,
        stream_name=resolved_settings.nats_recovery_stream_name,
    )
    application.state.recovery_service = RecoveryVerificationService(
        resolved_settings,
        incident_service=incident_service,
        publisher=recovery_publisher,
    )
    application.dependency_overrides[get_settings] = lambda: resolved_settings

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    application.include_router(api_router)
    return application


app = create_app()
