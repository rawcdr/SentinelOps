"""Optional Isolation Forest detector with reproducible seed, scaling, and serialization."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.ml.feature_extraction import (
    DEFAULT_FEATURES,
    extract_feature_matrix,
    map_metric_to_feature,
)
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.telemetry.schemas.envelope import TelemetryEnvelope


class IsolationForestDetector:
    """Optional lightweight CPU-only Isolation Forest detector for multivariate metrics."""

    detector_id = "ml_isolation_forest"
    version = "1.0.0"

    def __init__(
        self,
        *,
        feature_names: tuple[str, ...] = DEFAULT_FEATURES,
        contamination: float = 0.05,
        n_estimators: int = 100,
        random_state: int = 42,
    ) -> None:
        self.feature_names = feature_names
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        self.fill_medians: dict[str, float] = {}
        self.decision_threshold: float = 0.0
        self.is_fitted = False
        self.metadata: dict[str, Any] = {}
        self._latest_service_vector: dict[str, dict[str, float | None]] = {}

    def fit(
        self,
        train_rows: list[dict[str, float | None]],
        *,
        training_manifest: dict[str, Any] | None = None,
        calibration_quantile: float | None = None,
    ) -> dict[str, Any]:
        """Fit StandardScaler + IsolationForest strictly on training features (never test data)."""
        if len(train_rows) < 10:
            raise ValueError("IsolationForestDetector requires at least 10 training rows")

        # Compute per-feature training medians for missing-value imputation
        self.fill_medians = {}
        for fname in self.feature_names:
            vals = [float(v) for r in train_rows if (v := r.get(fname)) is not None]
            self.fill_medians[fname] = float(np.median(vals)) if vals else 0.0

        extracted = extract_feature_matrix(train_rows, feature_names=self.feature_names, fill_medians=self.fill_medians)
        scaled = self.scaler.fit_transform(extracted.matrix)
        self.model.fit(scaled)
        scores = self.model.decision_function(scaled)
        if calibration_quantile is not None:
            self.decision_threshold = float(np.quantile(scores, calibration_quantile))
        else:
            self.decision_threshold = 0.0
        self.is_fitted = True
        self.metadata = {
            "detector_id": self.detector_id,
            "version": self.version,
            "trained_at": datetime.now(UTC).isoformat(),
            "training_samples": len(train_rows),
            "feature_names": list(self.feature_names),
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "decision_threshold": self.decision_threshold,
            "training_manifest": training_manifest or {},
        }
        return self.metadata

    def score_rows(self, rows: list[dict[str, float | None]]) -> tuple[NDArray[np.float64], NDArray[np.int64]]:
        """Return (anomaly_scores_higher_more_anomalous, binary_predictions)."""
        if not self.is_fitted:
            raise RuntimeError("IsolationForestDetector is not fitted")
        extracted = extract_feature_matrix(rows, feature_names=self.feature_names, fill_medians=self.fill_medians)
        scaled = self.scaler.transform(extracted.matrix)
        raw_df = self.model.decision_function(scaled)
        preds = (raw_df < self.decision_threshold).astype(np.int64)
        # Flip sign so higher score = stronger anomaly for PR-AUC / ROC-AUC
        return (-raw_df).astype(np.float64), preds

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Evaluate incoming metric envelope against fitted IsolationForest if available."""
        if not self.is_fitted or envelope.event_type != "metric":
            return None
        payload = envelope.payload
        metric_name = str(payload.get("metric_name") or "")
        feature = map_metric_to_feature(metric_name)
        val = payload.get("metric_value")
        if feature is None or val is None:
            return None

        service = payload.get("service_name")
        host = payload.get("host")
        resource = payload.get("resource_id")
        entity = str(service or host or resource or envelope.source)

        vec = self._latest_service_vector.setdefault(entity, {})
        vec[feature] = float(val)
        scores, preds = self.score_rows([vec])
        if int(preds[0]) != 1:
            return None

        anom_score = float(scores[0])
        completeness = len(vec) / len(self.feature_names)
        severity, sev_score = compute_severity(magnitude_ratio=1.0 + max(0.0, anom_score * 3.0))
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=completeness,
            independent_signals=1,
            correlation_strength=min(1.0, max(0.2, anom_score * 4.0)),
            missing_or_contradictory_penalty=max(0.0, (1.0 - completeness) * 0.2),
        )
        return DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, envelope.event_id),
            event_id=envelope.event_id,
            detector_id=self.detector_id,
            detector_type="ml",
            timestamp=envelope.occurred_at,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=str(resource) if resource else None,
            anomaly_type="ml_multivariate_outlier",
            severity=severity,
            observed_value=round(anom_score, 4),
            expected_value=round(-self.decision_threshold, 4),
            threshold=round(-self.decision_threshold, 4),
            deviation=round(anom_score + self.decision_threshold, 4),
            confidence=conf,
            evidence_ids=[envelope.event_id],
            source_dataset=envelope.source,
            explanation=(
                f"IsolationForest outlier on {entity} (score={anom_score:.4f}, "
                f"features_populated={len(vec)}/{len(self.feature_names)})."
            ),
            metadata={
                "detector_version": self.version,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )

    def save(self, artifact_dir: Path, name: str = "isolation_forest") -> tuple[Path, Path]:
        """Persist fitted model artifact and JSON metadata."""
        if not self.is_fitted:
            raise RuntimeError("Cannot save unfitted IsolationForestDetector")
        artifact_dir.mkdir(parents=True, exist_ok=True)
        model_path = artifact_dir / f"{name}.joblib"
        meta_path = artifact_dir / f"{name}.metadata.json"
        joblib.dump(
            {
                "scaler": self.scaler,
                "model": self.model,
                "fill_medians": self.fill_medians,
                "feature_names": self.feature_names,
                "decision_threshold": self.decision_threshold,
                "metadata": self.metadata,
            },
            model_path,
        )
        meta_path.write_text(json.dumps(self.metadata, indent=2), encoding="utf-8")
        return model_path, meta_path

    @classmethod
    def load(cls, model_path: Path) -> "IsolationForestDetector":
        """Load a previously serialized IsolationForestDetector artifact."""
        bundle = joblib.load(model_path)
        inst = cls(feature_names=tuple(bundle["feature_names"]))
        inst.scaler = bundle["scaler"]
        inst.model = bundle["model"]
        inst.fill_medians = bundle["fill_medians"]
        inst.decision_threshold = float(bundle["decision_threshold"])
        inst.metadata = bundle.get("metadata", {})
        inst.is_fitted = True
        return inst
