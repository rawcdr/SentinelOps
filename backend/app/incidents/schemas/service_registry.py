"""Service registry and topology dependency schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ServiceCriticality = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class ServiceCreate(BaseModel):
    """Request schema to register a monitored service."""

    service_name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    owner: str | None = Field(default=None, max_length=128)
    team: str | None = Field(default=None, max_length=128)
    environment: str = Field(default="production", max_length=64)
    criticality: ServiceCriticality = Field(default="MEDIUM")
    criticality_weight: float = Field(default=1.0, ge=0.5, le=5.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ServiceUpdate(BaseModel):
    """Partial update schema for an existing service."""

    description: str | None = Field(default=None, max_length=2000)
    owner: str | None = Field(default=None, max_length=128)
    team: str | None = Field(default=None, max_length=128)
    environment: str | None = Field(default=None, max_length=64)
    criticality: ServiceCriticality | None = None
    criticality_weight: float | None = Field(default=None, ge=0.5, le=5.0)
    metadata: dict[str, Any] | None = None


class ServiceSchema(BaseModel):
    """Persistent service registry response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    service_name: str
    description: str
    owner: str | None = None
    team: str | None = None
    environment: str
    criticality: str
    criticality_weight: float
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")
    created_at: datetime
    updated_at: datetime


class ServiceDependencyCreate(BaseModel):
    """Directed dependency edge creation request (source upstream -> target downstream)."""

    target_service: str = Field(min_length=1, max_length=128, description="Target service ID or service_name.")
    dependency_type: str = Field(default="sync_http", min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ServiceDependencySchema(BaseModel):
    """Directed dependency edge with resolved service names."""

    id: str
    source_service_id: str
    source_service_name: str
    target_service_id: str
    target_service_name: str
    dependency_type: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ServiceDependenciesResponse(BaseModel):
    """Upstream and downstream dependency graph neighborhood for one service."""

    service: ServiceSchema
    upstream: list[ServiceDependencySchema]
    downstream: list[ServiceDependencySchema]
