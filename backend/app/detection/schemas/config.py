"""Validated configuration models for rules, statistical detectors, ML, and service graph."""

from typing import Literal

from pydantic import BaseModel, Field

from app.detection.schemas.signal import SeverityLevel


class DetectionRuleConfig(BaseModel):
    """Configuration for a single deterministic detection rule."""

    rule_id: str
    name: str
    version: str = "1.0.0"
    enabled: bool = True
    rule_kind: Literal["threshold", "rate", "duration", "trend", "log_pattern", "health"]
    anomaly_type: str
    metric_patterns: list[str] = Field(default_factory=list)
    warning_threshold: float | None = None
    critical_threshold: float | None = None
    operator: Literal["gt", "gte", "lt", "lte"] = "gt"
    window_seconds: int = Field(default=60, ge=1)
    sustained_samples: int = Field(default=1, ge=1)
    min_samples: int = Field(default=1, ge=1)
    min_request_volume: int = Field(default=1, ge=1)
    cooldown_seconds: int = Field(default=60, ge=0)
    severity_warning: SeverityLevel = "MEDIUM"
    severity_critical: SeverityLevel = "CRITICAL"
    description: str = ""


class ServiceDependencyEdge(BaseModel):
    """Directed dependency edge: ``upstream`` depends on ``downstream``."""

    upstream: str
    downstream: str
    relationship: str = "calls"
    criticality: float = Field(default=1.0, ge=0.1, le=2.0)


class ServiceGraphConfig(BaseModel):
    """Manual/config-driven service dependency graph and criticality weights."""

    critical_services: dict[str, float] = Field(default_factory=dict)
    edges: list[ServiceDependencyEdge] = Field(default_factory=list)


class DetectorSuiteConfig(BaseModel):
    """Top-level validated YAML configuration for Phase 03 detection & correlation."""

    rules: list[DetectionRuleConfig] = Field(default_factory=list)
    zscore_window_size: int = Field(default=30, ge=5)
    zscore_min_observations: int = Field(default=10, ge=3)
    zscore_threshold: float = Field(default=3.0, gt=0.5)
    ewma_alpha: float = Field(default=0.3, gt=0.0, lt=1.0)
    ewma_min_observations: int = Field(default=10, ge=3)
    ewma_deviation_sigma: float = Field(default=3.0, gt=0.5)
    page_hinkley_delta: float = Field(default=0.05, ge=0.0)
    page_hinkley_lambda: float = Field(default=8.0, gt=0.0)
    page_hinkley_min_observations: int = Field(default=15, ge=5)
    log_window_seconds: int = Field(default=60, ge=5)
    log_error_burst_threshold: int = Field(default=5, ge=2)
    log_template_repeat_threshold: int = Field(default=3, ge=2)
    trace_slow_span_ms: float = Field(default=500.0, gt=0.0)
    trace_baseline_multiplier: float = Field(default=3.0, gt=1.0)
    correlation_window_seconds: int = Field(default=180, ge=5)
    candidate_cooldown_seconds: int = Field(default=300, ge=0)
    service_graph: ServiceGraphConfig = Field(default_factory=ServiceGraphConfig)
