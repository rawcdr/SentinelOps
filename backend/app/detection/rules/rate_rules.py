"""HTTP error-rate and volume-gated rate rules."""

from collections import defaultdict, deque
from datetime import datetime

from app.detection.rules.base_rule import BaseDetectionRule
from app.detection.schemas.config import DetectionRuleConfig
from app.detection.schemas.signal import DetectionSignal, SeverityLevel
from app.telemetry.schemas.envelope import TelemetryEnvelope


class ErrorRateRule(BaseDetectionRule):
    """Detects elevated HTTP 5xx error rates gated by minimum request volume."""

    def __init__(self, config: DetectionRuleConfig) -> None:
        super().__init__(config)
        self._req_history: dict[str, deque[tuple[datetime, bool, str]]] = defaultdict(lambda: deque(maxlen=500))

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

        # Support direct rate metrics (http_5xx_rate) OR raw HTTP status metrics (checkout_http_status)
        if "status" in metric_name.lower():
            req_win = self._req_history[entity_key]
            is_err = val >= 500.0
            req_win.append((envelope.occurred_at, is_err, envelope.event_id))
            while req_win and (envelope.occurred_at - req_win[0][0]).total_seconds() > self.config.window_seconds:
                req_win.popleft()
            if len(req_win) < self.config.min_request_volume:
                return None
            rate_val = sum(1 for _, err, _ in req_win if err) / len(req_win)
            evidence_ids = [eid for _, err, eid in req_win if err] or [envelope.event_id]
        else:
            attrs = payload.get("attributes") or {}
            req_vol = attrs.get("request_count")
            if req_vol is not None and int(req_vol) < self.config.min_request_volume:
                return None
            rate_val = val
            evidence_ids = [envelope.event_id]

        window = self._windows[entity_key]
        window.append((envelope.occurred_at, rate_val, envelope.event_id))
        self._prune_window(window, envelope.occurred_at)
        if len(window) < self.config.min_samples:
            return None

        recent = list(window)[-self.config.sustained_samples :]
        crit = self.config.critical_threshold
        warn = self.config.warning_threshold
        severity: SeverityLevel | None = None
        chosen_thresh: float | None = None

        if crit is not None and all(self._compare(v, crit) for _, v, _ in recent):
            severity = self.config.severity_critical
            chosen_thresh = crit
        elif warn is not None and all(self._compare(v, warn) for _, v, _ in recent):
            severity = self.config.severity_warning
            chosen_thresh = warn

        if severity is None or chosen_thresh is None or self._in_cooldown(entity_key, envelope.occurred_at):
            return None

        self._last_fired[entity_key] = envelope.occurred_at
        return self._build_signal(
            envelope=envelope,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=str(resource) if resource else None,
            observed_value=round(rate_val, 4),
            expected_value=chosen_thresh,
            threshold=chosen_thresh,
            deviation=round(rate_val - chosen_thresh, 4),
            severity=severity,
            evidence_ids=evidence_ids[-10:],
            explanation=(
                f"{self.config.name}: {metric_name} error rate={rate_val:.3f} exceeded " f"{chosen_thresh:.3f}."
            ),
        )
