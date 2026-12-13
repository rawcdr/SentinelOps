"""Allowlisted Remediation Action Registry with strict parameter schemas."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.remediation.models import RemediationActionRecord
from app.remediation.schemas import ActionDefinitionSchema, RiskLevel, validate_safe_identifier, validate_safe_text


class _StrictParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ClearCacheParams(_StrictParams):
    namespace: str = Field(default="pricing", min_length=1, max_length=64)
    max_entries: int = Field(default=1000, ge=1, le=50000)

    @field_validator("namespace")
    @classmethod
    def _safe_ns(cls, v: str) -> str:
        return validate_safe_identifier(v, "namespace")


class DisableFeatureFlagParams(_StrictParams):
    flag_name: str = Field(default="new_checkout_flow", min_length=1, max_length=64)

    @field_validator("flag_name")
    @classmethod
    def _safe_flag(cls, v: str) -> str:
        return validate_safe_identifier(v, "flag_name")


class RestartServiceParams(_StrictParams):
    graceful_drain_seconds: int = Field(default=10, ge=0, le=60)
    reason: str = Field(default="Clear hung worker pool", min_length=3, max_length=256)

    @field_validator("reason")
    @classmethod
    def _safe_reason(cls, v: str) -> str:
        return validate_safe_text(v, "reason")


class ScaleReplicasParams(_StrictParams):
    replicas: int = Field(ge=1, le=20)


class RestoreConfigParams(_StrictParams):
    config_version: str = Field(default="v1.4.1", min_length=1, max_length=64)

    @field_validator("config_version")
    @classmethod
    def _safe_ver(cls, v: str) -> str:
        return validate_safe_identifier(v, "config_version")


class ExecuteRollbackParams(_StrictParams):
    target_revision: str = Field(default="rev-prev-stable", min_length=1, max_length=64)

    @field_validator("target_revision")
    @classmethod
    def _safe_rev(cls, v: str) -> str:
        return validate_safe_identifier(v, "target_revision")


_PARAM_VALIDATORS: dict[str, type[BaseModel]] = {
    "clear_cache": ClearCacheParams,
    "disable_feature_flag": DisableFeatureFlagParams,
    "restart_service": RestartServiceParams,
    "scale_replicas": ScaleReplicasParams,
    "restore_service_config": RestoreConfigParams,
    "execute_rollback": ExecuteRollbackParams,
}

DEFAULT_ACTIONS: tuple[ActionDefinitionSchema, ...] = (
    ActionDefinitionSchema(
        action_id="disable_feature_flag",
        name="Disable Simulated Feature Flag",
        description="Safely toggle off a simulated runtime feature flag while retaining prior flag state.",
        risk_level="LOW",
        rollback_capable=True,
        rollback_action_id="enable_feature_flag",
        timeout_seconds=5.0,
        parameter_schema=DisableFeatureFlagParams.model_json_schema(),
        preconditions=["target_service_healthy_or_degraded", "flag_name_registered"],
        expected_outcome={"flag_enabled": False},
    ),
    ActionDefinitionSchema(
        action_id="clear_cache",
        name="Clear Simulated Application Cache",
        description="Evict entries in a simulated service cache namespace (non-rollbackable).",
        risk_level="LOW",
        rollback_capable=False,
        rollback_action_id=None,
        timeout_seconds=5.0,
        parameter_schema=ClearCacheParams.model_json_schema(),
        preconditions=["target_service_registered"],
        expected_outcome={"cache_entries": 0},
    ),
    ActionDefinitionSchema(
        action_id="restart_service",
        name="Restart Simulated Application Service",
        description="Perform controlled rolling restart of a simulated service instance.",
        risk_level="MEDIUM",
        rollback_capable=True,
        rollback_action_id="restore_worker_state",
        timeout_seconds=10.0,
        parameter_schema=RestartServiceParams.model_json_schema(),
        preconditions=["target_service_registered", "replicas_gte_1"],
        expected_outcome={"restart_incremented": True, "healthy": True},
    ),
    ActionDefinitionSchema(
        action_id="scale_replicas",
        name="Scale Simulated Service Replicas",
        description="Adjust simulated service replica count within safe bounds [1..20].",
        risk_level="MEDIUM",
        rollback_capable=True,
        rollback_action_id="restore_replica_count",
        timeout_seconds=10.0,
        parameter_schema=ScaleReplicasParams.model_json_schema(),
        preconditions=["target_service_registered", "replicas_within_1_to_20"],
        expected_outcome={"replicas_updated": True},
    ),
    ActionDefinitionSchema(
        action_id="restore_service_config",
        name="Restore Simulated Service Configuration",
        description="Revert simulated service configuration to a validated prior version.",
        risk_level="HIGH",
        rollback_capable=True,
        rollback_action_id="restore_previous_config",
        timeout_seconds=15.0,
        parameter_schema=RestoreConfigParams.model_json_schema(),
        preconditions=["target_service_registered", "supporting_evidence_present"],
        expected_outcome={"config_version_updated": True},
    ),
    ActionDefinitionSchema(
        action_id="execute_rollback",
        name="Execute Simulated Deployment Rollback",
        description="Roll back simulated service deployment revision preserving previous revision snapshot.",
        risk_level="HIGH",
        rollback_capable=True,
        rollback_action_id="restore_deployment_revision",
        timeout_seconds=15.0,
        parameter_schema=ExecuteRollbackParams.model_json_schema(),
        preconditions=["target_service_registered", "supporting_evidence_present"],
        expected_outcome={"revision_restored": True},
    ),
)


class InvalidActionError(ValueError):
    """Raised when an action is not registered, disabled, or has invalid parameters."""


class ActionRegistry:
    """Deterministic allowlist registry validating remediation actions & parameters."""

    def __init__(self, actions: tuple[ActionDefinitionSchema, ...] = DEFAULT_ACTIONS) -> None:
        self._actions: dict[str, ActionDefinitionSchema] = {a.action_id: a for a in actions}

    def list_actions(self) -> list[ActionDefinitionSchema]:
        return list(self._actions.values())

    def get(self, action_id: str) -> ActionDefinitionSchema:
        act = self._actions.get(action_id)
        if act is None or not act.enabled:
            raise InvalidActionError(f"Action '{action_id}' is not in the allowed remediation registry")
        return act

    def validate_parameters(self, action_id: str, params: dict[str, Any]) -> dict[str, Any]:
        self.get(action_id)
        validator = _PARAM_VALIDATORS.get(action_id)
        if validator is None:
            raise InvalidActionError(f"No parameter schema validator registered for '{action_id}'")
        try:
            validated = validator.model_validate(params)
        except ValidationError as exc:
            raise InvalidActionError(f"Invalid parameters for '{action_id}': {exc}") from exc
        return validated.model_dump()

    def seed_database(self, session: Session) -> int:
        """Persist registered action metadata into ``remediation_actions`` table idempotently."""
        existing = {a.action_id: a for a in session.scalars(select(RemediationActionRecord)).all()}
        created = 0
        for act in self._actions.values():
            if act.action_id not in existing:
                session.add(
                    RemediationActionRecord(
                        action_id=act.action_id,
                        name=act.name,
                        description=act.description,
                        risk_level=act.risk_level,
                        rollback_capable=act.rollback_capable,
                        rollback_action_id=act.rollback_action_id,
                        timeout_seconds=act.timeout_seconds,
                        parameter_schema=act.parameter_schema,
                        preconditions=act.preconditions,
                        expected_outcome=act.expected_outcome,
                        enabled=act.enabled,
                    )
                )
                created += 1
        return created

    def effective_risk(self, action_id: str, requested_risk: RiskLevel | None = None) -> RiskLevel:
        """Return the higher of registered action risk and plan-declared risk."""
        act = self.get(action_id)
        if requested_risk is None:
            return act.risk_level
        order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        return requested_risk if order[requested_risk] >= order[act.risk_level] else act.risk_level
