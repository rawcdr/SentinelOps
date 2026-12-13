"""Configurable service dependency graph for upstream/downstream correlation."""

from collections import defaultdict

from app.detection.schemas.config import ServiceGraphConfig


class ServiceDependencyGraph:
    """Directed dependency graph between services with criticality lookup."""

    def __init__(self, config: ServiceGraphConfig | None = None) -> None:
        self.config = config or ServiceGraphConfig()
        self._downstream: dict[str, dict[str, str]] = defaultdict(dict)
        self._upstream: dict[str, dict[str, str]] = defaultdict(dict)
        for edge in self.config.edges:
            self._downstream[edge.upstream][edge.downstream] = edge.relationship
            self._upstream[edge.downstream][edge.upstream] = edge.relationship

    def criticality(self, service: str | None) -> float:
        """Return configured criticality weight for ``service`` (default 1.0)."""
        if not service:
            return 1.0
        return self.config.critical_services.get(service, 1.0)

    def relationship_reason(self, svc_a: str | None, svc_b: str | None) -> str | None:
        """Return explicit dependency explanation if ``svc_a`` and ``svc_b`` are connected."""
        if not svc_a or not svc_b:
            return None
        if svc_a == svc_b:
            return None
        if svc_b in self._downstream.get(svc_a, {}):
            rel = self._downstream[svc_a][svc_b]
            return f"service_dependency:{svc_a}->{svc_b} ({rel})"
        if svc_a in self._downstream.get(svc_b, {}):
            rel = self._downstream[svc_b][svc_a]
            return f"service_dependency:{svc_b}->{svc_a} ({rel})"
        # Check common downstream dependency (e.g. both checkout and payment depend on postgres-db)
        shared_down = set(self._downstream.get(svc_a, {}).keys()) & set(self._downstream.get(svc_b, {}).keys())
        if shared_down:
            target = sorted(shared_down)[0]
            return f"shared_downstream_dependency:{svc_a}&{svc_b}->{target}"
        return None
