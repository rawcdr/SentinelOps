"""API router package."""

from fastapi import APIRouter

from app.api.routes.datasets import router as datasets_router
from app.api.routes.detection import router as detection_router
from app.api.routes.health import router as health_router
from app.api.routes.ingestion import router as ingestion_router

api_router = APIRouter()
api_router.include_router(health_router, tags=["health"])
api_router.include_router(datasets_router)
api_router.include_router(ingestion_router)
api_router.include_router(detection_router)

__all__ = ["api_router"]
