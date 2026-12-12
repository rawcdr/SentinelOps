"""Adapter registry mapping stable dataset IDs to BaseDatasetAdapter classes."""

from pathlib import Path

from app.data.adapters.aiops_challenge import AIOpsChallenge2020Adapter
from app.data.adapters.aiopsarena import AIOpsArenaAdapter
from app.data.adapters.base import BaseDatasetAdapter
from app.data.adapters.google_cluster import GoogleClusterTraceAdapter
from app.data.adapters.loghub import BGLAdapter, HDFSAdapter, OpenStackAdapter
from app.data.adapters.opentelemetry_demo import OpenTelemetryDemoAdapter
from app.data.adapters.rcaeval import RCAEvalRE2Adapter


class UnknownDatasetError(KeyError):
    """Raised when a requested dataset_id is not registered."""


class AdapterRegistry:
    """In-memory registry for dataset adapter classes."""

    def __init__(self) -> None:
        self._adapters: dict[str, type[BaseDatasetAdapter]] = {}

    def register(self, adapter_cls: type[BaseDatasetAdapter]) -> None:
        """Register an adapter class under its ``dataset_id``."""
        self._adapters[adapter_cls.dataset_id] = adapter_cls

    def list_ids(self) -> list[str]:
        """Return sorted registered dataset identifiers."""
        return sorted(self._adapters.keys())

    def create(self, dataset_id: str, peripherals_root: Path) -> BaseDatasetAdapter:
        """Instantiate the adapter for ``dataset_id``."""
        cls = self._adapters.get(dataset_id)
        if cls is None:
            raise UnknownDatasetError(f"Unknown dataset_id: {dataset_id}")
        return cls(peripherals_root=peripherals_root)


def build_default_adapter_registry() -> AdapterRegistry:
    """Create the default SentinelOps registry containing all Phase 01 adapters."""
    registry = AdapterRegistry()
    for adapter_cls in (
        HDFSAdapter,
        BGLAdapter,
        OpenStackAdapter,
        AIOpsChallenge2020Adapter,
        RCAEvalRE2Adapter,
        AIOpsArenaAdapter,
        GoogleClusterTraceAdapter,
        OpenTelemetryDemoAdapter,
    ):
        registry.register(adapter_cls)
    return registry
