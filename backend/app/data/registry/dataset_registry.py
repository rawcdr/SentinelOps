"""Dataset registry for discovering and caching metadata across registered adapters."""

from pathlib import Path

from app.data.adapters.base import BaseDatasetAdapter
from app.data.registry.adapter_registry import AdapterRegistry, build_default_adapter_registry
from app.data.schemas.dataset_metadata import DatasetMetadata


class DatasetRegistry:
    """Provides unified metadata lookup across all configured dataset adapters."""

    def __init__(
        self,
        peripherals_root: Path,
        adapter_registry: AdapterRegistry | None = None,
    ) -> None:
        self.peripherals_root = peripherals_root
        self.adapter_registry = adapter_registry or build_default_adapter_registry()
        self._instances: dict[str, BaseDatasetAdapter] = {}

    def list_dataset_ids(self) -> list[str]:
        """Return all registered dataset identifiers."""
        return self.adapter_registry.list_ids()

    def get_adapter(self, dataset_id: str) -> BaseDatasetAdapter:
        """Return a cached adapter instance for ``dataset_id``."""
        if dataset_id not in self._instances:
            self._instances[dataset_id] = self.adapter_registry.create(dataset_id, self.peripherals_root)
        return self._instances[dataset_id]

    def list_metadata(self, *, refresh: bool = False) -> list[DatasetMetadata]:
        """Inspect and return metadata for every registered dataset."""
        results: list[DatasetMetadata] = []
        for dataset_id in self.list_dataset_ids():
            adapter = self.get_adapter(dataset_id)
            results.append(adapter.inspect() if refresh else adapter.get_metadata())
        return results

    def get_metadata(self, dataset_id: str, *, refresh: bool = False) -> DatasetMetadata:
        """Inspect and return metadata for a single dataset."""
        adapter = self.get_adapter(dataset_id)
        return adapter.inspect() if refresh else adapter.get_metadata()
