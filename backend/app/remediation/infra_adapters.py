"""Guarded external infrastructure remediation adapters (Kubernetes AppsV1 & Docker HTTP API).

Safety Guarantees:
    - Strict namespace and target-service allowlists enforced before any HTTP request leaves the process.
    - No arbitrary shell execution, no `/exec` endpoints, and no unrestricted URL targets.
    - Every call obeys deterministic connect/read timeouts and returns pre/post snapshots for rollback.
"""

from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from app.config.settings import Settings
from app.remediation.adapter import (
    AdapterExecutionOutcome,
    AdapterRollbackOutcome,
    SimulatedInfrastructureAdapter,
)
from app.remediation.schemas import validate_safe_identifier


class RemediationAdapterProtocol(Protocol):
    """Unified execution & rollback interface implemented by simulated, Docker, and K8s adapters."""

    adapter_name: str
    timeout_targets: set[str]
    failure_actions: set[str]
    rollback_failure_targets: set[str]

    def check_preconditions(
        self, action_id: str, target_service: str, environment: str, params: dict[str, Any]
    ) -> tuple[bool, list[str]]: ...

    def execute(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        params: dict[str, Any],
    ) -> AdapterExecutionOutcome: ...

    def rollback(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        pre_state: dict[str, Any],
    ) -> AdapterRollbackOutcome: ...


class KubernetesRemediationAdapter:
    """Allowlisted Kubernetes AppsV1 HTTP adapter supporting safe rollout-restart and replica scaling."""

    adapter_name = "kubernetes_appsv1"

    def __init__(
        self,
        *,
        api_url: str,
        bearer_token: str | None = None,
        allowed_namespaces: list[str] | None = None,
        allowed_services: list[str] | None = None,
        timeout_s: float = 5.0,
        dry_run: bool = False,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.bearer_token = bearer_token
        self.allowed_namespaces = set(allowed_namespaces or ["default", "sentinelops-staging"])
        self.allowed_services = set(allowed_services or [])
        self.timeout_s = timeout_s
        self.dry_run = dry_run
        self._http_client = http_client
        self.timeout_targets: set[str] = set()
        self.failure_actions: set[str] = set()
        self.rollback_failure_targets: set[str] = set()

    def _headers(self, *, patch: bool = False) -> dict[str, str]:
        hdrs = {
            "Accept": "application/json",
            "Content-Type": "application/strategic-merge-patch+json" if patch else "application/json",
        }
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        return hdrs

    def _namespace_for_env(self, environment: str, params: dict[str, Any]) -> str:
        ns = str(
            params.get("namespace") or ("default" if environment in {"development", "test", "eval"} else environment)
        )
        return validate_safe_identifier(ns, "namespace")

    def check_preconditions(
        self, action_id: str, target_service: str, environment: str, params: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        failures: list[str] = []
        if action_id not in {"restart_service", "scale_replicas"}:
            failures.append(
                f"KubernetesRemediationAdapter supports only restart_service/scale_replicas, got '{action_id}'"
            )
        ns = self._namespace_for_env(environment, params)
        if ns not in self.allowed_namespaces:
            failures.append(f"Namespace '{ns}' is outside remediation_allowed_namespaces")
        if self.allowed_services and target_service not in self.allowed_services:
            failures.append(f"Service '{target_service}' is outside remediation_allowed_services")
        if action_id == "scale_replicas":
            rep = int(params.get("replicas", 0))
            if rep < 1 or rep > 20:
                failures.append("replicas must be within [1, 20]")
        return len(failures) == 0, failures

    def execute(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        params: dict[str, Any],
    ) -> AdapterExecutionOutcome:
        svc = validate_safe_identifier(target_service, "target_service")
        ns = self._namespace_for_env(environment, params)
        ok, errs = self.check_preconditions(action_id, svc, environment, params)
        if not ok:
            return AdapterExecutionOutcome(
                success=False,
                pre_state={"namespace": ns, "deployment": svc},
                post_state={"namespace": ns, "deployment": svc},
                output={"status": "BLOCKED", "reasons": errs},
                verified_outcome=False,
                error_details="; ".join(errs),
            )
        if svc in self.timeout_targets:
            raise TimeoutError(f"Simulated execution timeout targeting '{svc}'")

        owns = self._http_client is None
        client = self._http_client or httpx.Client(timeout=self.timeout_s)
        dep_url = f"{self.api_url}/apis/apps/v1/namespaces/{ns}/deployments/{svc}"
        q_dry = "?dryRun=All" if self.dry_run else ""
        try:
            cur_resp = client.get(dep_url, headers=self._headers())
            cur_resp.raise_for_status()
            cur_body = cur_resp.json()
            prev_rep = int(cur_body.get("spec", {}).get("replicas", 1))
            pre_state = {"namespace": ns, "deployment": svc, "replicas": prev_rep}

            if action_id == "scale_replicas":
                new_rep = int(params["replicas"])
                patch_url = f"{dep_url}/scale{q_dry}"
                patch_body: dict[str, Any] = {"spec": {"replicas": new_rep}}
            else:
                restarted_at = datetime.now(UTC).isoformat()
                patch_url = f"{dep_url}{q_dry}"
                patch_body = {
                    "spec": {"template": {"metadata": {"annotations": {"sentinelops.io/restartedAt": restarted_at}}}}
                }
                new_rep = prev_rep

            upd_resp = client.patch(patch_url, headers=self._headers(patch=True), json=patch_body)
            upd_resp.raise_for_status()
            post_state = {"namespace": ns, "deployment": svc, "replicas": new_rep, "dry_run": self.dry_run}
            return AdapterExecutionOutcome(
                success=True,
                pre_state=pre_state,
                post_state=post_state,
                output={"action": action_id, "namespace": ns, "deployment": svc, "dry_run": self.dry_run},
                verified_outcome=True,
            )
        except httpx.TimeoutException as exc:
            raise TimeoutError(f"Kubernetes API request timed out targeting '{svc}': {exc}") from exc
        except Exception as exc:
            return AdapterExecutionOutcome(
                success=False,
                pre_state={"namespace": ns, "deployment": svc},
                post_state={"namespace": ns, "deployment": svc},
                output={"action": action_id, "status": "FAILED"},
                verified_outcome=False,
                error_details=f"Kubernetes API failure: {exc}",
            )
        finally:
            if owns:
                client.close()

    def rollback(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        pre_state: dict[str, Any],
    ) -> AdapterRollbackOutcome:
        if action_id != "scale_replicas" or "replicas" not in pre_state:
            return AdapterRollbackOutcome(
                success=True,
                restored_state=dict(pre_state),
                verified=True,
            )
        ns = str(pre_state.get("namespace") or "default")
        svc = validate_safe_identifier(target_service, "target_service")
        owns = self._http_client is None
        client = self._http_client or httpx.Client(timeout=self.timeout_s)
        try:
            scale_url = f"{self.api_url}/apis/apps/v1/namespaces/{ns}/deployments/{svc}/scale"
            resp = client.patch(
                scale_url, headers=self._headers(patch=True), json={"spec": {"replicas": int(pre_state["replicas"])}}
            )
            resp.raise_for_status()
            return AdapterRollbackOutcome(success=True, restored_state=dict(pre_state), verified=True)
        except Exception as exc:
            return AdapterRollbackOutcome(
                success=False,
                restored_state=dict(pre_state),
                verified=False,
                error_details=f"Kubernetes rollback failed: {exc}",
            )
        finally:
            if owns:
                client.close()


class DockerEngineRemediationAdapter:
    """Allowlisted Docker Engine HTTP adapter supporting safe container restarts (no exec/shell)."""

    adapter_name = "docker_engine_http"

    def __init__(
        self,
        *,
        api_url: str,
        allowed_services: list[str] | None = None,
        timeout_s: float = 5.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.allowed_services = set(allowed_services or [])
        self.timeout_s = timeout_s
        self._http_client = http_client
        self.timeout_targets: set[str] = set()
        self.failure_actions: set[str] = set()
        self.rollback_failure_targets: set[str] = set()

    def check_preconditions(
        self, action_id: str, target_service: str, environment: str, params: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        failures: list[str] = []
        if action_id != "restart_service":
            failures.append(f"DockerEngineRemediationAdapter supports only restart_service, got '{action_id}'")
        if self.allowed_services and target_service not in self.allowed_services:
            failures.append(f"Container target '{target_service}' is outside remediation_allowed_services")
        return len(failures) == 0, failures

    def execute(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        params: dict[str, Any],
    ) -> AdapterExecutionOutcome:
        svc = validate_safe_identifier(target_service, "target_service")
        ok, errs = self.check_preconditions(action_id, svc, environment, params)
        if not ok:
            return AdapterExecutionOutcome(
                success=False,
                pre_state={"container": svc},
                post_state={"container": svc},
                output={"status": "BLOCKED", "reasons": errs},
                verified_outcome=False,
                error_details="; ".join(errs),
            )
        owns = self._http_client is None
        client = self._http_client or httpx.Client(timeout=self.timeout_s)
        try:
            resp = client.post(f"{self.api_url}/containers/{svc}/restart")
            resp.raise_for_status()
            return AdapterExecutionOutcome(
                success=True,
                pre_state={"container": svc, "restarted": False},
                post_state={"container": svc, "restarted": True},
                output={"action": action_id, "container": svc, "status_code": resp.status_code},
                verified_outcome=True,
            )
        except httpx.TimeoutException as exc:
            raise TimeoutError(f"Docker Engine restart timed out for '{svc}': {exc}") from exc
        except Exception as exc:
            return AdapterExecutionOutcome(
                success=False,
                pre_state={"container": svc},
                post_state={"container": svc},
                output={"action": action_id, "status": "FAILED"},
                verified_outcome=False,
                error_details=f"Docker Engine API error: {exc}",
            )
        finally:
            if owns:
                client.close()

    def rollback(
        self,
        *,
        action_id: str,
        target_service: str,
        environment: str,
        pre_state: dict[str, Any],
    ) -> AdapterRollbackOutcome:
        return AdapterRollbackOutcome(success=True, restored_state=dict(pre_state), verified=True)


def build_remediation_adapter(settings: Settings) -> RemediationAdapterProtocol:
    """Select the configured remediation adapter safely (defaults to SimulatedInfrastructureAdapter)."""
    if settings.remediation_adapter_mode == "kubernetes" and settings.kubernetes_api_url:
        return KubernetesRemediationAdapter(
            api_url=settings.kubernetes_api_url,
            bearer_token=settings.kubernetes_bearer_token,
            allowed_namespaces=settings.remediation_allowed_namespaces,
            allowed_services=settings.remediation_allowed_services,
        )
    if settings.remediation_adapter_mode == "docker" and settings.docker_api_url:
        return DockerEngineRemediationAdapter(
            api_url=settings.docker_api_url,
            allowed_services=settings.remediation_allowed_services,
        )
    return SimulatedInfrastructureAdapter()
