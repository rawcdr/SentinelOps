"""Threshold and trend-based rules for CPU, memory, disk, and database saturation."""

from app.detection.rules.base_rule import BaseDetectionRule
from app.detection.schemas.signal import DetectionSignal, SeverityLevel
from app.telemetry.schemas.envelope import TelemetryEnvelope


class ThresholdAndTrendRule(BaseDetectionRule):
    """Evaluates sustained threshold violations and optional rising trend pressure."""

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        if not self.config.enabled or envelope.event_type != "metric":
            return None

        payload = envelope.payload
        metric_name = str(payload.get("metric_name") or "")
        if not self.matches_metric(metric_name):
            return None

        raw_val = payload.get("metric_value")
        if raw_val is None:
            return None
        val = float(raw_val)

        service = payload.get("service_name")
        host = payload.get("host")
        resource = payload.get("resource_id")
        entity_key = f"{service or host or resource or envelope.source}:{metric_name}"

        window = self._windows[entity_key]
        window.append((envelope.occurred_at, val, envelope.event_id))
        self._prune_window(window, envelope.occurred_at)

        if len(window) < self.config.min_samples:
            return None

        recent = list(window)[-self.config.sustained_samples :]
        crit = self.config.critical_threshold
        warn = self.config.warning_threshold

        chosen_thresh: float | None = None
        severity: SeverityLevel | None = None
        if (
            crit is not None
            and len(recent) >= self.config.sustained_samples
            and all(self._compare(v, crit) for _, v, _ in recent)
        ):
            chosen_thresh = crit
            severity = self.config.severity_critical
        elif (
            warn is not None
            and len(recent) >= self.config.sustained_samples
            and all(self._compare(v, warn) for _, v, _ in recent)
        ):
            chosen_thresh = warn
            severity = self.config.severity_warning
        elif self.config.rule_kind == "trend" and warn is not None and len(window) >= 4:
            # Rising memory/disk trend approaching warning threshold
            vals = [v for _, v, _ in list(window)[-4:]]
            if all(vals[i] < vals[i + 1] for i in range(len(vals) - 1)) and vals[-1] >= warn * 0.9:
                chosen_thresh = warn
                severity = self.config.severity_warning

        if severity is None or chosen_thresh is None:
            return None
        if self._in_cooldown(entity_key, envelope.occurred_at):
            return None

        self._last_fired[entity_key] = envelope.occurred_at
        evidence_ids = [eid for _, _, eid in recent]
        deviation = round(val - chosen_thresh, 4)
        return self._build_signal(
            envelope=envelope,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=str(resource) if resource else None,
            observed_value=val,
            expected_value=chosen_thresh,
            threshold=chosen_thresh,
            deviation=deviation,
            severity=severity,
            evidence_ids=evidence_ids,
            explanation=(
                f"{self.config.name}: {metric_name}={val:.3f} violated threshold "
                f"{chosen_thresh:.3f} over {len(recent)} sample(s)."
            ),
        )
