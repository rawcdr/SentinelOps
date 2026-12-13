"""Grouped log sequence anomaly detector for block_id (HDFS) and vm_uuid (OpenStack) entities."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.log_analysis.template_analysis import extract_template
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.telemetry.schemas.envelope import TelemetryEnvelope

_BLK_RE = re.compile(r"\b(blk_-?\d+)\b")
_INSTANCE_UUID_RE = re.compile(
    r"\[instance:\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\]"
)
_UUID_RE = re.compile(r"(?<!req-)\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")

BASE_SEQUENCE_FEATURES: tuple[str, ...] = (
    "event_count",
    "log_event_count",
    "unique_templates",
    "duration_seconds",
    "mean_inter_arrival_s",
    "max_inter_arrival_s",
    "error_ratio",
    "warn_ratio",
    "unseen_template_ratio",
    "rare_template_ratio",
    "unseen_transition_ratio",
    "min_template_freq_log",
)


def extract_entity_id(payload: dict[str, Any], *, entity_key: str) -> str | None:
    """Extract session entity identifier (block_id, vm_uuid, etc.) safely without fabricating."""
    attrs = payload.get("attributes")
    if isinstance(attrs, dict):
        raw_attr = attrs.get(entity_key)
        if raw_attr:
            return str(raw_attr)

    msg = str(payload.get("message") or "")
    if entity_key == "block_id":
        m = _BLK_RE.search(msg)
        return m.group(1) if m else None
    if entity_key == "vm_uuid":
        m_inst = _INSTANCE_UUID_RE.search(msg)
        if m_inst:
            return m_inst.group(1)
        m = _UUID_RE.search(msg)
        return m.group(1) if m else None

    for candidate in (payload.get("resource_id"), payload.get("service_name"), payload.get("host")):
        if candidate:
            return str(candidate)
    return None


@dataclass(frozen=True, slots=True)
class SequenceScoreResult:
    """Evaluation output for a single grouped log entity session."""

    entity_id: str
    event_count: int
    telemetry_available: bool
    statistical_score: float
    isolation_forest_score: float
    is_anomaly_statistical: bool
    is_anomaly_iforest: bool
    features: dict[str, float]
    trigger_signal: DetectionSignal | None = None


class SequenceAnomalyDetector:
    """Fits template vocabulary, transition baseline, and anomaly scorers on grouped training entities.

    Never reads ground-truth labels during feature extraction or inference. Supports both
    a simpler robust statistical distance scorer (`statistical`) and `IsolationForest` (`ml`)
    for empirical model justification.
    """

    detector_id = "log_sequence_analyzer"
    version = "1.0.0"

    def __init__(
        self,
        *,
        entity_key: str = "block_id",
        max_vocab: int = 48,
        contamination: float = 0.04,
        stat_threshold: float = 3.0,
        random_state: int = 42,
    ) -> None:
        self.entity_key = entity_key
        self.max_vocab = max_vocab
        self.contamination = contamination
        self.stat_threshold = stat_threshold
        self.random_state = random_state

        self.vocab_templates: tuple[str, ...] = ()
        self.train_template_counts: Counter[str] = Counter()
        self.train_transitions: set[tuple[str, str]] = set()
        self.total_train_events: int = 0
        self.rare_threshold_count: int = 2

        self._feature_names: tuple[str, ...] = BASE_SEQUENCE_FEATURES
        self._medians: NDArray[np.float64] = np.array([], dtype=np.float64)
        self._scales: NDArray[np.float64] = np.array([], dtype=np.float64)
        self._scaler = StandardScaler()
        self._iforest = IsolationForest(
            n_estimators=120,
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        self.is_fitted: bool = False

    def _ordered_templates(self, events: list[TelemetryEnvelope]) -> tuple[list[TelemetryEnvelope], list[str]]:
        ordered = sorted(events, key=lambda e: e.occurred_at)
        tids: list[str] = []
        for env in ordered:
            p = env.payload
            tid = str(p.get("template_id") or "")
            if not tid:
                tid, _ = extract_template(
                    str(p.get("message") or ""),
                    normalized_message=str(p.get("normalized_message") or "") or None,
                )
            tids.append(tid)
        return ordered, tids

    def extract_features(self, events: list[TelemetryEnvelope]) -> dict[str, float]:
        """Extract pure observable behavioral/template sequence features (zero label leakage)."""
        ordered, tids = self._ordered_templates(events)
        n = len(ordered)
        if n == 0:
            return {}

        dur = max(0.0, (ordered[-1].occurred_at - ordered[0].occurred_at).total_seconds())
        gaps = [max(0.0, (ordered[i + 1].occurred_at - ordered[i].occurred_at).total_seconds()) for i in range(n - 1)]
        mean_gap = sum(gaps) / len(gaps) if gaps else 0.0
        max_gap = max(gaps) if gaps else 0.0

        err_count = 0
        warn_count = 0
        for env in ordered:
            sev = str(env.payload.get("severity") or "UNKNOWN").upper()
            if sev in {"ERROR", "FATAL"}:
                err_count += 1
            elif sev == "WARN":
                warn_count += 1

        unseen_cnt = sum(1 for tid in tids if self.train_template_counts.get(tid, 0) == 0)
        rare_cnt = sum(1 for tid in tids if self.train_template_counts.get(tid, 0) < self.rare_threshold_count)
        min_freq_log = min(math.log1p(self.train_template_counts.get(tid, 0)) for tid in tids)

        if n > 1 and self.train_transitions:
            unseen_trans = sum(1 for i in range(n - 1) if (tids[i], tids[i + 1]) not in self.train_transitions)
            unseen_trans_ratio = unseen_trans / (n - 1)
        else:
            unseen_trans_ratio = 0.0

        feats: dict[str, float] = {
            "event_count": float(n),
            "log_event_count": math.log1p(n),
            "unique_templates": float(len(set(tids))),
            "duration_seconds": dur,
            "mean_inter_arrival_s": mean_gap,
            "max_inter_arrival_s": max_gap,
            "error_ratio": err_count / n,
            "warn_ratio": warn_count / n,
            "unseen_template_ratio": unseen_cnt / n,
            "rare_template_ratio": rare_cnt / n,
            "unseen_transition_ratio": unseen_trans_ratio,
            "min_template_freq_log": min_freq_log,
        }

        counts = Counter(tids)
        for idx, v_tid in enumerate(self.vocab_templates):
            feats[f"tpl_{idx}"] = counts.get(v_tid, 0) / n
        return feats

    def _to_vector(self, feats: dict[str, float]) -> list[float]:
        return [float(feats.get(name, 0.0)) for name in self._feature_names]

    def fit(self, train_entities: dict[str, list[TelemetryEnvelope]]) -> dict[str, Any]:
        """Fit template vocabulary, baseline scales, and IsolationForest strictly on training groups."""
        non_empty = {eid: evs for eid, evs in train_entities.items() if evs}
        if len(non_empty) < 5:
            raise ValueError("SequenceAnomalyDetector requires at least 5 non-empty training entities")

        self.train_template_counts = Counter()
        self.train_transitions = set()
        self.total_train_events = 0

        for evs in non_empty.values():
            _, tids = self._ordered_templates(evs)
            self.train_template_counts.update(tids)
            self.total_train_events += len(tids)
            for i in range(len(tids) - 1):
                self.train_transitions.add((tids[i], tids[i + 1]))

        self.rare_threshold_count = max(2, int(round(0.005 * self.total_train_events)))
        self.vocab_templates = tuple(tid for tid, _ in self.train_template_counts.most_common(self.max_vocab))
        self._feature_names = BASE_SEQUENCE_FEATURES + tuple(f"tpl_{i}" for i in range(len(self.vocab_templates)))

        matrix_rows = [self._to_vector(self.extract_features(evs)) for evs in non_empty.values()]
        mat = np.asarray(matrix_rows, dtype=np.float64)

        # Robust baseline (median + MAD/std scale) for lightweight statistical sequence scorer
        medians = np.median(mat, axis=0)
        mads = np.median(np.abs(mat - medians), axis=0) * 1.4826
        stds = np.std(mat, axis=0)
        scales = np.maximum.reduce([mads, stds * 0.5, np.full_like(medians, 1e-3)])
        self._medians = medians
        self._scales = scales

        scaled = self._scaler.fit_transform(mat)
        self._iforest.fit(scaled)
        self.is_fitted = True

        return {
            "entity_key": self.entity_key,
            "train_entities": len(non_empty),
            "vocab_size": len(self.vocab_templates),
            "transition_count": len(self.train_transitions),
            "contamination": self.contamination,
            "random_state": self.random_state,
        }

    def score_entity(self, entity_id: str, events: list[TelemetryEnvelope]) -> SequenceScoreResult:
        """Score a single grouped entity session, distinguishing unavailable telemetry."""
        if not self.is_fitted:
            raise RuntimeError("SequenceAnomalyDetector must be fitted before scoring")
        if not events:
            return SequenceScoreResult(
                entity_id=entity_id,
                event_count=0,
                telemetry_available=False,
                statistical_score=0.0,
                isolation_forest_score=0.0,
                is_anomaly_statistical=False,
                is_anomaly_iforest=False,
                features={},
            )

        feats = self.extract_features(events)
        vec = np.asarray([self._to_vector(feats)], dtype=np.float64)

        # Robust max/RMS z-distance across core structural features
        z_vec = np.abs(vec[0] - self._medians) / self._scales
        core_len = len(BASE_SEQUENCE_FEATURES)
        core_rms = float(np.sqrt(np.mean(np.square(z_vec[:core_len]))))
        max_z = float(np.max(z_vec))
        stat_score = round(0.6 * core_rms + 0.4 * min(max_z, 25.0), 4)
        stat_pred = stat_score >= self.stat_threshold

        scaled = self._scaler.transform(vec)
        raw_df = float(self._iforest.decision_function(scaled)[0])
        if_score = round(-raw_df, 4)
        if_pred = raw_df < 0.0

        sig: DetectionSignal | None = None
        if stat_pred or if_pred:
            ordered = sorted(events, key=lambda e: e.occurred_at)
            anchor = ordered[-1]
            mag = max(stat_score / max(self.stat_threshold, 1e-6), 1.0 + max(0.0, if_score))
            severity, sev_score = compute_severity(magnitude_ratio=mag)
            conf, conf_method, breakdown = compute_confidence(
                data_completeness=1.0,
                independent_signals=int(stat_pred) + int(if_pred),
                correlation_strength=min(1.0, max(stat_score / 6.0, 0.5 + if_score)),
            )
            sig = DetectionSignal(
                signal_id=build_deterministic_id(self.detector_id, entity_id, anchor.event_id),
                event_id=anchor.event_id,
                detector_id=self.detector_id,
                detector_type="log",
                timestamp=anchor.occurred_at,
                service_name=str(anchor.payload.get("service_name") or entity_id),
                host=str(anchor.payload.get("host")) if anchor.payload.get("host") else None,
                resource_id=entity_id,
                anomaly_type="log_sequence_anomaly",
                severity=severity,
                observed_value=stat_score,
                expected_value=0.0,
                threshold=self.stat_threshold,
                deviation=round(stat_score - self.stat_threshold, 4),
                confidence=conf,
                evidence_ids=[e.event_id for e in ordered[:5]],
                source_dataset=anchor.source,
                explanation=(
                    f"Log sequence anomaly for {self.entity_key}={entity_id}: "
                    f"count={len(ordered)}, unseen_tpl={feats['unseen_template_ratio']:.2f}, "
                    f"unseen_trans={feats['unseen_transition_ratio']:.2f}, "
                    f"stat_score={stat_score:.2f}, if_score={if_score:.3f}."
                ),
                metadata={
                    "detector_version": self.version,
                    "entity_key": self.entity_key,
                    "entity_id": entity_id,
                    "statistical_score": stat_score,
                    "isolation_forest_score": if_score,
                    "severity_score": sev_score,
                    "confidence_method": conf_method,
                    "confidence_breakdown": breakdown,
                },
            )

        return SequenceScoreResult(
            entity_id=entity_id,
            event_count=len(events),
            telemetry_available=True,
            statistical_score=stat_score,
            isolation_forest_score=if_score,
            is_anomaly_statistical=stat_pred,
            is_anomaly_iforest=if_pred,
            features=feats,
            trigger_signal=sig,
        )

    @staticmethod
    def group_envelopes(
        envelopes: list[TelemetryEnvelope],
        *,
        entity_key: str,
    ) -> dict[str, list[TelemetryEnvelope]]:
        """Group log TelemetryEnvelopes by entity_id (preserving order)."""
        groups: dict[str, list[TelemetryEnvelope]] = {}
        for env in envelopes:
            if env.event_type != "log":
                continue
            eid = extract_entity_id(env.payload, entity_key=entity_key)
            if eid is None:
                continue
            groups.setdefault(eid, []).append(env)
        return groups
