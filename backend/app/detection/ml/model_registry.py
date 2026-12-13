"""Optional ML model registry allowing independent activation without blocking detection."""

from app.detection.ml.isolation_forest import IsolationForestDetector


class MLModelRegistry:
    """Manages optional ML anomaly detectors; live detection works with zero models loaded."""

    def __init__(self) -> None:
        self._models: dict[str, IsolationForestDetector] = {}

    def register(self, name: str, detector: IsolationForestDetector) -> None:
        """Register an active ML detector under ``name``."""
        self._models[name] = detector

    def get(self, name: str) -> IsolationForestDetector | None:
        """Return registered model if present."""
        return self._models.get(name)

    def list_models(self) -> list[dict[str, object]]:
        """Return metadata summaries of registered models."""
        return [{"name": k, "is_fitted": v.is_fitted, **v.metadata} for k, v in self._models.items()]
