"""Persistent Service Registry and Dependency Graph synchronized with Phase 03 topology."""

from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.schemas.config import ServiceGraphConfig
from app.incidents.models import ServiceDependencyRecord, ServiceRecord
from app.incidents.schemas.service_registry import (
    ServiceCreate,
    ServiceDependenciesResponse,
    ServiceDependencyCreate,
    ServiceDependencySchema,
    ServiceSchema,
    ServiceUpdate,
)

_DEFAULT_GRAPH_PATH = Path(__file__).resolve().parents[1] / "detection" / "config" / "default_rules.yaml"

_DEFAULT_OWNERSHIP: dict[str, dict[str, str]] = {
    "frontend": {"owner": "web-sre@sentinelops.local", "team": "edge-experience", "criticality": "HIGH"},
    "checkout-service": {
        "owner": "commerce-oncall@sentinelops.local",
        "team": "checkout-core",
        "criticality": "CRITICAL",
    },
    "payment-service": {
        "owner": "payments-oncall@sentinelops.local",
        "team": "payments-core",
        "criticality": "CRITICAL",
    },
    "postgres-db": {"owner": "dba-oncall@sentinelops.local", "team": "data-platform", "criticality": "CRITICAL"},
}


class ServiceNotFoundError(LookupError):
    """Raised when a service is not found by ID or service_name."""


class DuplicateServiceError(ValueError):
    """Raised when attempting to register an already existing service_name."""


class InvalidDependencyError(ValueError):
    """Raised for self-dependencies or conflicting dependency declarations."""


class ServiceRegistryService:
    """Manages persistent service metadata, ownership, and directed dependency topology."""

    def __init__(self, graph_yaml_path: Path | None = None) -> None:
        self.graph_yaml_path = graph_yaml_path or _DEFAULT_GRAPH_PATH

    def seed_default_topology(self, session: Session) -> int:
        """Idempotently seed services & dependency edges from Phase 03 YAML topology."""
        raw = yaml.safe_load(self.graph_yaml_path.read_text(encoding="utf-8"))
        graph_cfg = ServiceGraphConfig.model_validate(raw.get("service_graph", {}))

        created_count = 0
        service_names = set(graph_cfg.critical_services.keys())
        for edge in graph_cfg.edges:
            service_names.add(edge.upstream)
            service_names.add(edge.downstream)

        existing = {s.service_name: s for s in session.scalars(select(ServiceRecord)).all()}
        for name in sorted(service_names):
            if name in existing:
                continue
            weight = float(graph_cfg.critical_services.get(name, 1.0))
            meta_defaults = _DEFAULT_OWNERSHIP.get(name, {})
            crit = meta_defaults.get("criticality", "HIGH" if weight >= 1.5 else "MEDIUM")
            svc = ServiceRecord(
                service_name=name,
                description=f"Seeded SentinelOps service ({name})",
                owner=meta_defaults.get("owner", "sre@sentinelops.local"),
                team=meta_defaults.get("team", "platform-sre"),
                environment="development",
                criticality=crit,
                criticality_weight=weight,
                metadata_json={"seeded_from": "default_rules.yaml"},
            )
            session.add(svc)
            existing[name] = svc
            created_count += 1
        session.flush()

        existing_edges = {
            (d.source_service_id, d.target_service_id, d.dependency_type)
            for d in session.scalars(select(ServiceDependencyRecord)).all()
        }
        for edge in graph_cfg.edges:
            src = existing[edge.upstream]
            dst = existing[edge.downstream]
            key = (src.id, dst.id, edge.relationship)
            if key in existing_edges:
                continue
            session.add(
                ServiceDependencyRecord(
                    source_service_id=src.id,
                    target_service_id=dst.id,
                    dependency_type=edge.relationship,
                    metadata_json={"seeded_from": "default_rules.yaml", "criticality": edge.criticality},
                )
            )
            existing_edges.add(key)
        return created_count

    def resolve_service(self, session: Session, identifier: str) -> ServiceRecord:
        """Resolve a service by UUID ``id`` or unique ``service_name``."""
        svc = session.scalar(
            select(ServiceRecord).where((ServiceRecord.id == identifier) | (ServiceRecord.service_name == identifier))
        )
        if svc is None:
            raise ServiceNotFoundError(f"Service '{identifier}' not found")
        return svc

    def list_services(self, session: Session, *, limit: int = 100, offset: int = 0) -> tuple[int, list[ServiceRecord]]:
        all_rows = list(session.scalars(select(ServiceRecord).order_by(ServiceRecord.service_name.asc())).all())
        return len(all_rows), all_rows[offset : offset + limit]

    def create_service(self, session: Session, req: ServiceCreate) -> ServiceRecord:
        if session.scalar(select(ServiceRecord).where(ServiceRecord.service_name == req.service_name)) is not None:
            raise DuplicateServiceError(f"Service '{req.service_name}' already exists")
        svc = ServiceRecord(
            service_name=req.service_name,
            description=req.description,
            owner=req.owner,
            team=req.team,
            environment=req.environment,
            criticality=req.criticality,
            criticality_weight=req.criticality_weight,
            metadata_json=dict(req.metadata),
        )
        session.add(svc)
        session.flush()
        return svc

    def update_service(self, session: Session, identifier: str, req: ServiceUpdate) -> ServiceRecord:
        svc = self.resolve_service(session, identifier)
        if req.description is not None:
            svc.description = req.description
        if req.owner is not None:
            svc.owner = req.owner
        if req.team is not None:
            svc.team = req.team
        if req.environment is not None:
            svc.environment = req.environment
        if req.criticality is not None:
            svc.criticality = req.criticality
        if req.criticality_weight is not None:
            svc.criticality_weight = req.criticality_weight
        if req.metadata is not None:
            svc.metadata_json = dict(req.metadata)
        session.flush()
        return svc

    def add_dependency(
        self, session: Session, source_identifier: str, req: ServiceDependencyCreate
    ) -> ServiceDependencySchema:
        src = self.resolve_service(session, source_identifier)
        dst = self.resolve_service(session, req.target_service)
        if src.id == dst.id:
            raise InvalidDependencyError("Self-dependency is not permitted")
        existing = session.scalar(
            select(ServiceDependencyRecord).where(
                ServiceDependencyRecord.source_service_id == src.id,
                ServiceDependencyRecord.target_service_id == dst.id,
                ServiceDependencyRecord.dependency_type == req.dependency_type,
            )
        )
        if existing is not None:
            return ServiceDependencySchema(
                id=existing.id,
                source_service_id=src.id,
                source_service_name=src.service_name,
                target_service_id=dst.id,
                target_service_name=dst.service_name,
                dependency_type=existing.dependency_type,
                metadata=existing.metadata_json,
                created_at=existing.created_at,
            )
        dep = ServiceDependencyRecord(
            source_service_id=src.id,
            target_service_id=dst.id,
            dependency_type=req.dependency_type,
            metadata_json=dict(req.metadata),
        )
        session.add(dep)
        session.flush()
        return ServiceDependencySchema(
            id=dep.id,
            source_service_id=src.id,
            source_service_name=src.service_name,
            target_service_id=dst.id,
            target_service_name=dst.service_name,
            dependency_type=dep.dependency_type,
            metadata=dep.metadata_json,
            created_at=dep.created_at,
        )

    def get_dependencies(self, session: Session, identifier: str) -> ServiceDependenciesResponse:
        svc = self.resolve_service(session, identifier)
        all_services = {s.id: s.service_name for s in session.scalars(select(ServiceRecord)).all()}
        outbound = list(
            session.scalars(
                select(ServiceDependencyRecord).where(ServiceDependencyRecord.source_service_id == svc.id)
            ).all()
        )
        inbound = list(
            session.scalars(
                select(ServiceDependencyRecord).where(ServiceDependencyRecord.target_service_id == svc.id)
            ).all()
        )

        def _to_schema(d: ServiceDependencyRecord) -> ServiceDependencySchema:
            return ServiceDependencySchema(
                id=d.id,
                source_service_id=d.source_service_id,
                source_service_name=all_services.get(d.source_service_id, d.source_service_id),
                target_service_id=d.target_service_id,
                target_service_name=all_services.get(d.target_service_id, d.target_service_id),
                dependency_type=d.dependency_type,
                metadata=d.metadata_json,
                created_at=d.created_at,
            )

        return ServiceDependenciesResponse(
            service=ServiceSchema.model_validate(svc),
            upstream=[_to_schema(d) for d in inbound],
            downstream=[_to_schema(d) for d in outbound],
        )
