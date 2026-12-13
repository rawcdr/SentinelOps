"""Safe Simulated Infrastructure Adapter (no shell, subprocess, or real Docker execution)."""

import copy
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class AdapterExecutionOutcome:
    """Result returned by SimulatedInfrastructureAdapter after execution & outcome check."""

    success: bool
    pre_state: dict[str, Any]
    post_state: dict[str, Any]
    output: dict[str, Any]
    verified_outcome: bool
    error_details: str | None = None


@dataclass(slots=True)
class AdapterRollbackOutcome:
    """Verified rollback outcome returned after restoring pre-execution state."""

    success: bool
    restored_state: dict[str, Any]
    verified: bool
    error_details: str | None = None


class SimulatedInfrastructureAdapter:
    """Deterministic in-memory simulator for safe remediation & rollback testing."""

    adapter_name = "simulated_infra"

    def __init__(self) -> None:
        self._services: dict[tuple[str, str], dict[str, Any]] = {}
        # Deterministic test hooks for failure / timeout / rollback-failure simulation
        self.timeout_targets: set[str] = set()
        self.failure_actions: set[str] = set()
        self.rollback_failure_targets: set[str] = set()

    def ensure_service_state(self, service_name: str, environment: str = "development") -> dict[str, Any]:
        key = (environment, service_name)
        if key not in self._services:
            self._services[key] = {
                "service_name": service_name,
                "environment": environment,
                "replicas": 2,
                "config_version": "v1.4.2",
                "revision": "rev-104",
                "feature_flags": {"new_checkout_flow": True, "strict_retry": True},
                "caches": {"pricing": 120, "session": 45, "catalog": 200},
                "restart_count": 0,
                "healthy": True,
            }
        return self._services[key]

    def get_state_snapshot(self, service_name: str, environment: str = "development") -> dict[str, Any]:
        return copy.deepcopy(self.ensure_service_state(service_name, environment))

    def check_preconditions(
        self, action_id: str, target_service: str, environment: str, params: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        state = self.ensure_service_state(target_service, environment)
        failures: list[str] = []
        if action_id == "scale_replicas":
            rep = int(params.get("replicas", 0))
            if rep < 1 or rep > 20:
                failures.append("replicas must be within [1, 20]")
        elif action_id == "disable_feature_flag":
            flag = str(params.get("flag_name", ""))
            if not flag:
                failures.append("flag_name must be non-empty")
        elif action_id == "restart_service" and int(state.get("replicas", 0)) < 1:
            failures.append("cannot restart service with 0 replicas")
        return len(failures) == 0, failures

    def execute(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        params: dict[str, Any],
    ) -> AdapterExecutionOutcome:
        pre_state = self.get_state_snapshot(target_service, environment)

        if target_service in self.timeout_targets:
            # Simulate exceeded action timeout cleanly without sleeping indefinitely
            raise TimeoutError(f"Simulated execution timeout targeting '{target_service}'")

        if action_id in self.failure_actions:
            return AdapterExecutionOutcome(
                success=False,
                pre_state=pre_state,
                post_state=copy.deepcopy(pre_state),
                output={"action": action_id, "status": "FAILED"},
                verified_outcome=False,
                error_details=f"Simulated adapter execution failure for action '{action_id}'",
            )

        state = self.ensure_service_state(target_service, environment)
        output: dict[str, Any] = {"action": action_id, "target_service": target_service, "environment": environment}
        verified = False

        if action_id == "disable_feature_flag":
            flag = str(params["flag_name"])
            state["feature_flags"][flag] = False
            verified = state["feature_flags"].get(flag) is False
            output["flag_name"] = flag
            output["enabled"] = False
        elif action_id == "clear_cache":
            ns = str(params["namespace"])
            cleared = int(state["caches"].get(ns, 0))
            state["caches"][ns] = 0
            verified = state["caches"].get(ns) == 0
            output["namespace"] = ns
            output["entries_cleared"] = cleared
        elif action_id == "restart_service":
            state["restart_count"] = int(state["restart_count"]) + 1
            state["healthy"] = True
            verified = state["restart_count"] == int(pre_state["restart_count"]) + 1
            output["restart_count"] = state["restart_count"]
        elif action_id == "scale_replicas":
            new_rep = int(params["replicas"])
            state["replicas"] = new_rep
            verified = int(state["replicas"]) == new_rep
            output["previous_replicas"] = pre_state["replicas"]
            output["replicas"] = new_rep
        elif action_id == "restore_service_config":
            ver = str(params["config_version"])
            state["config_version"] = ver
            verified = state["config_version"] == ver
            output["previous_config_version"] = pre_state["config_version"]
            output["config_version"] = ver
        elif action_id == "execute_rollback":
            rev = str(params["target_revision"])
            state["revision"] = rev
            verified = state["revision"] == rev
            output["previous_revision"] = pre_state["revision"]
            output["revision"] = rev
        else:
            return AdapterExecutionOutcome(
                success=False,
                pre_state=pre_state,
                post_state=copy.deepcopy(pre_state),
                output=output,
                verified_outcome=False,
                error_details=f"Unsupported simulated action '{action_id}'",
            )

        return AdapterExecutionOutcome(
            success=verified,
            pre_state=pre_state,
            post_state=self.get_state_snapshot(target_service, environment),
            output=output,
            verified_outcome=verified,
        )

    def rollback(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        pre_state: dict[str, Any],
    ) -> AdapterRollbackOutcome:
        if target_service in self.rollback_failure_targets:
            return AdapterRollbackOutcome(
                success=False,
                restored_state=self.get_state_snapshot(target_service, environment),
                verified=False,
                error_details=f"Simulated rollback failure for '{target_service}' ({action_id})",
            )

        key = (environment, target_service)
        self._services[key] = copy.deepcopy(pre_state)
        current = self.get_state_snapshot(target_service, environment)
        verified = current == pre_state
        return AdapterRollbackOutcome(
            success=verified,
            restored_state=current,
            verified=verified,
            error_details=None if verified else "State verification mismatch after rollback",
        )
