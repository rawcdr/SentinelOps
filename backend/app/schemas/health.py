"""Health endpoint response schema."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Response returned by GET /health."""

    status: Literal["ok", "degraded"] = Field(description="Overall backend readiness status.")
    service: str = Field(description="Service name.")
    version: str = Field(description="Application semantic version.")
    environment: str = Field(description="Deployment environment identifier.")
    timestamp: datetime = Field(description="UTC timestamp when health was evaluated.")
