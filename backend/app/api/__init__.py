"""API router package."""

from fastapi import APIRouter

from app.api.routes.datasets import router as datasets_router
from app.api.routes.detection import router as detection_router
from app.api.routes.health import router as health_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.ingestion import router as ingestion_router
from app.api.routes.investigations import router as investigations_router
from app.api.routes.observability import router as observability_router
from app.api.routes.recovery import router as recovery_router
from app.api.routes.remediations import router as remediations_router
from app.api.routes.services import router as services_router

api_router = APIRouter()
api_router.include_router(health_router, tags=["health"])
api_router.include_router(observability_router)
api_router.include_router(datasets_router)
api_router.include_router(ingestion_router)
api_router.include_router(detection_router)
api_router.include_router(incidents_router)
api_router.include_router(services_router)
api_router.include_router(investigations_router)
api_router.include_router(remediations_router)
api_router.include_router(recovery_router)

__all__ = ["api_router"]
