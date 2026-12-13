"""Abstract base class and bounded window state for deterministic detection rules."""

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from datetime import datetime

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.schemas.config import DetectionRuleConfig
from app.detection.schemas.signal import DetectionSignal, SeverityLevel
from app.detection.scoring.confidence import compute_confidence
from app.telemetry.schemas.envelope import TelemetryEnvelope


class BaseDetectionRule(ABC):
    """Base deterministic rule managing bounded per-entity sliding windows and cooldowns."""

    def __init__(self, config: DetectionRuleConfig) -> None:
        self.config = config
        self._windows: dict[str, deque[tuple[datetime, float, str]]] = defaultdict(
            lambda: deque(maxlen=max(32, config.sustained_samples * 10))
        )
        self._last_fired: dict[str, datetime] = {}

    def matches_metric(self, metric_name: str) -> bool:
        """Return True if ``metric_name`` matches any configured rule pattern."""
        lower = metric_name.lower()
        return any(pat.lower() in lower for pat in self.config.metric_patterns)

    def _compare(self, value: float, threshold: float) -> bool:
        op = self.config.operator
        if op == "gt":
            return value > threshold
        if op == "gte":
            return value >= threshold
        if op == "lt":
            return value < threshold
        return value <= threshold

    def _in_cooldown(self, entity_key: str, ts: datetime) -> bool:
        last = self._last_fired.get(entity_key)
        if last is None or self.config.cooldown_seconds <= 0:
            return False
        return (ts - last).total_seconds() < self.config.cooldown_seconds

    def _prune_window(self, window: deque[tuple[datetime, float, str]], ts: datetime) -> None:
        while window and (ts - window[0][0]).total_seconds() > self.config.window_seconds:
            window.popleft()

    def _build_signal(
        self,
        *,
        envelope: TelemetryEnvelope,
        service_name: str | None,
        host: str | None,
        resource_id: str | None,
        observed_value: float | None,
        expected_value: float | None,
        threshold: float | None,
        deviation: float | None,
        severity: SeverityLevel,
        evidence_ids: list[str],
        explanation: str,
        data_completeness: float = 1.0,
    ) -> DetectionSignal:
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=data_completeness,
            independent_signals=1,
            correlation_strength=0.6 if len(evidence_ids) > 1 else 0.4,
        )
        sig_id = build_deterministic_id(
            self.config.rule_id,
            envelope.event_id,
            str(envelope.occurred_at.isoformat()),
        )
        return DetectionSignal(
            signal_id=sig_id,
            event_id=envelope.event_id,
            detector_id=self.config.rule_id,
            detector_type="rule",
            timestamp=envelope.occurred_at,
            service_name=service_name,
            host=host,
            resource_id=resource_id,
            anomaly_type=self.config.anomaly_type,
            severity=severity,
            observed_value=observed_value,
            expected_value=expected_value,
            threshold=threshold,
            deviation=deviation,
            confidence=conf,
            evidence_ids=evidence_ids,
            source_dataset=envelope.source,
            source_type=str(
                (envelope.payload.get("attributes") or {}).get("_sentinelops", {}).get("source_type", "live_http")
            ),
            explanation=explanation,
            metadata={
                "rule_version": self.config.version,
                "rule_kind": self.config.rule_kind,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )

    @abstractmethod
    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Evaluate a single TelemetryEnvelope deterministically."""
