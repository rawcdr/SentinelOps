"""FastAPI application factory and ASGI entrypoint."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import api_router
from app.config.settings import Settings, get_settings
from app.core.logging import configure_logging
from app.detection.services.detection_service import DetectionService
from app.telemetry.services.telemetry_service import TelemetryService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage application startup and shutdown lifecycle."""
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    telemetry_service: TelemetryService = app.state.telemetry_service
    await telemetry_service.startup()
    try:
        yield
    finally:
        await telemetry_service.shutdown()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the SentinelOps FastAPI application."""
    resolved_settings = settings or get_settings()

    application = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description="Autonomous SRE Incident Commander — Phase 02 Telemetry & Ingestion API",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    telemetry_service = TelemetryService(resolved_settings)
    application.state.telemetry_service = telemetry_service
    application.state.detection_service = DetectionService(
        resolved_settings,
        nats_manager=telemetry_service.nats_manager,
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
