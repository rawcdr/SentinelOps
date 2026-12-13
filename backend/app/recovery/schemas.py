"""Pydantic v2 contracts for Phase 07 Independent Recovery Verification & Hardening."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.remediation.schemas import validate_human_actor, validate_safe_identifier, validate_safe_text
from app.telemetry.schemas.envelope import TelemetryEnvelope

RecoveryStatus = Literal[
    "PENDING",
    "VERIFYING",
    "RECOVERED",
    "PARTIALLY_RECOVERED",
    "NOT_RECOVERED",
    "INCONCLUSIVE",
    "VERIFICATION_FAILED",
    "TIMED_OUT",
    "CANCELLED",
]

ObservationSourceType = Literal["health", "metric", "log", "trace", "slo"]
ObservationStatus = Literal["HEALTHY", "DEGRADED", "FAILED", "MISSING", "INSUFFICIENT"]
BaselineQuality = Literal["VALID", "STALE", "INSUFFICIENT", "UNRELIABLE"]


class VerificationWindowConfig(BaseModel):
    """Configurable recovery observation window and polling contract."""

    min_samples: int = Field(default=3, ge=1, le=200)
    min_sustained_seconds: float = Field(default=60.0, ge=0.0, le=3600.0)
    max_duration_seconds: float = Field(default=300.0, ge=1.0, le=7200.0)
    poll_interval_seconds: float = Field(default=10.0, ge=0.05, le=300.0)
    require_health: bool = True
    require_metrics: bool = True
    require_logs: bool = False
    require_traces: bool = False
    require_slo: bool = True
    auto_resolve_incident: bool = True


class SLOPolicyConfig(BaseModel):
    """Explicitly configured SLO targets (never fabricated)."""

    policy_id: str = "default_sre_slo_v1"
    availability_target: float = Field(default=0.99, ge=0.5, le=1.0)
    p95_latency_ms: float = Field(default=350.0, gt=1.0, le=60000.0)
    error_rate_target: float = Field(default=0.02, ge=0.0, le=1.0)
    cpu_utilization_max: float = Field(default=75.0, ge=1.0, le=100.0)
    memory_utilization_max: float = Field(default=80.0, ge=1.0, le=100.0)
    db_pool_utilization_max: float = Field(default=80.0, ge=1.0, le=100.0)
    disk_utilization_max: float = Field(default=85.0, ge=1.0, le=100.0)
    min_samples: int = Field(default=3, ge=1, le=200)


class ServiceHealthSnapshot(BaseModel):
    """Multi-signal health snapshot for an individual service and its dependencies."""

    service_name: str = Field(min_length=1, max_length=128)
    environment: str = Field(default="development", max_length=64)
    http_ok: bool = True
    readiness_ok: bool = True
    liveness_ok: bool = True
    db_connected: bool = True
    dependencies_healthy: bool = True
    failed_dependencies: list[str] = Field(default_factory=list)
    restart_stable: bool = True
    availability_ratio: float | None = Field(default=1.0, ge=0.0, le=1.0)
    checked_at: datetime | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("service_name", "environment")
    @classmethod
    def _safe_ident(cls, value: str) -> str:
        return validate_safe_identifier(value)


class BaselineCaptureInput(BaseModel):
    """Input for capturing or evaluating a pre-remediation baseline."""

    incident_id: str = Field(min_length=1, max_length=128)
    service_name: str = Field(min_length=1, max_length=128)
    environment: str = Field(default="development", max_length=64)
    metric_name: str = Field(min_length=1, max_length=128)
    values: list[float] = Field(default_factory=list)
    aggregation_method: Literal["mean", "p95", "median"] = "mean"
    window_start: datetime
    window_end: datetime
    source_references: list[str] = Field(default_factory=list)
    ttl_seconds: float = Field(default=7200.0, ge=1.0, le=86400.0)

    @field_validator("service_name", "environment", "metric_name")
    @classmethod
    def _safe_names(cls, value: str) -> str:
        return validate_safe_identifier(value)


class RecoveryBaselineSchema(BaseModel):
    """Persisted recovery baseline view."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    service_name: str
    environment: str
    metric_name: str
    baseline_value: float
    aggregation_method: str
    sample_count: int
    window_start: datetime
    window_end: datetime
    source_references: list[str]
    quality_status: BaselineQuality | str
    expires_at: datetime
    created_at: datetime


class RecoveryTelemetryBundle(BaseModel):
    """Post-remediation evidence bundle evaluated deterministically by RecoveryVerificationService."""

    environment: str = Field(default="development", max_length=64)
    telemetry_healthy: bool = True
    elapsed_seconds: float | None = Field(default=None, ge=0.0)
    service_health: list[ServiceHealthSnapshot] = Field(default_factory=list)
    envelopes: list[TelemetryEnvelope] = Field(default_factory=list)
    # Optional deterministic failure hooks for resilience testing (no arbitrary execution)
    simulate_infra_error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RecoveryVerificationCreate(BaseModel):
    """Request to initiate independent recovery verification after remediation execution."""

    incident_id: str = Field(min_length=1, max_length=128)
    remediation_id: str | None = Field(default=None, max_length=128)
    execution_id: str | None = Field(default=None, max_length=128)
    baseline_id: str | None = Field(default=None, max_length=128)
    affected_services: list[str] = Field(default_factory=list)
    expected_recovery_conditions: dict[str, Any] = Field(default_factory=dict)
    window_config: VerificationWindowConfig = Field(default_factory=VerificationWindowConfig)
    slo_config: SLOPolicyConfig = Field(default_factory=SLOPolicyConfig)
    telemetry: RecoveryTelemetryBundle | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)
    created_by: str | None = Field(default=None, min_length=2, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("affected_services")
    @classmethod
    def _safe_services(cls, values: list[str]) -> list[str]:
        return [validate_safe_identifier(v, "affected_service") for v in values]

    @field_validator("created_by")
    @classmethod
    def _safe_creator(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "created_by")


class RetryVerificationInput(BaseModel):
    """Re-run independent evaluation over updated post-action telemetry."""

    telemetry: RecoveryTelemetryBundle | None = None
    actor: str | None = Field(default=None, min_length=2, max_length=128)
    reason: str = Field(default="Re-evaluate recovery state", min_length=3, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _safe_actor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "actor")

    @field_validator("reason")
    @classmethod
    def _safe_reason(cls, value: str) -> str:
        return validate_safe_text(value, "reason")


class CancelVerificationInput(BaseModel):
    """Cancel an active or pending recovery verification."""

    actor: str | None = Field(default=None, min_length=2, max_length=128)
    reason: str = Field(min_length=3, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("actor")
    @classmethod
    def _safe_actor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_human_actor(value, "actor")


class RecoveryObservationSchema(BaseModel):
    """Serialized independent observation row."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    verification_id: str
    source_type: ObservationSourceType | str
    service_name: str
    metric_name: str
    observed_value: float | None = None
    expected_value: float | None = None
    threshold: float | None = None
    passed: bool | None = None
    status: ObservationStatus | str
    timestamp: datetime
    source_reference: str
    details: dict[str, Any] = Field(default_factory=dict, validation_alias="details_json")


class RecoveryDecisionSchema(BaseModel):
    """Append-only recovery verdict entry."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    verification_id: str
    status: RecoveryStatus | str
    decision_reason: str
    evidence_ids: list[str] = Field(default_factory=list)
    evaluated_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class RecoveryVerificationSchema(BaseModel):
    """Compact verification summary."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    idempotency_key: str
    incident_id: str
    remediation_id: str | None = None
    execution_id: str | None = None
    baseline_id: str | None = None
    affected_services: list[str]
    status: RecoveryStatus | str
    decision_reason: str
    verification_window: dict[str, Any]
    created_by: str
    started_at: datetime
    completed_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict, validation_alias="metadata_json")


class RecoveryVerificationDetail(RecoveryVerificationSchema):
    """Full verification detail including observations and append-only decision trail."""

    observations: list[RecoveryObservationSchema] = Field(default_factory=list)
    decisions: list[RecoveryDecisionSchema] = Field(default_factory=list)


class PaginatedVerificationsResponse(BaseModel):
    """Paginated recovery verification results."""

    total: int
    count: int
    verifications: list[RecoveryVerificationSchema]


class RecoveryStatistics(BaseModel):
    """Operational Phase 07 recovery statistics."""

    total_verifications: int
    by_status: dict[str, int]
    recovered_count: int
    partially_recovered_count: int
    not_recovered_count: int
    inconclusive_count: int
    failed_or_timed_out_count: int
    incidents_auto_resolved: int
    regressions_detected: int


class IncidentRecoveryStatus(BaseModel):
    """Recovery status overview for a specific incident."""

    incident_id: str
    incident_status: str
    latest_verification: RecoveryVerificationSchema | None = None


class ServiceHealthReport(BaseModel):
    """Service health & dependency summary for `/services/{service_name}/health`."""

    service_name: str
    database_reachable: bool
    downstream_dependencies: list[str] = Field(default_factory=list)
    upstream_dependents: list[str] = Field(default_factory=list)
    latest_observations: list[RecoveryObservationSchema] = Field(default_factory=list)
    inferred_health_status: str
