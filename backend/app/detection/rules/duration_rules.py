"""Duration/latency and service health/log pattern rules."""

import re

from app.detection.rules.base_rule import BaseDetectionRule
from app.detection.schemas.config import DetectionRuleConfig
from app.detection.schemas.signal import DetectionSignal, SeverityLevel
from app.telemetry.schemas.envelope import TelemetryEnvelope

_CRITICAL_LOG_RE = re.compile(
    r"(exception|timeout|connection\s+refused|pool\s+exhausted|outofmemory|oom|fatal|500|502|503)",
    re.IGNORECASE,
)


class DurationAndHealthRule(BaseDetectionRule):
    """Evaluates API latency violations, health-check drops, and critical log bursts."""

    def __init__(self, config: DetectionRuleConfig) -> None:
        super().__init__(config)

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        if not self.config.enabled:
            return None

        if self.config.rule_kind == "log_pattern":
            return self._eval_log_pattern(envelope)

        if envelope.event_type != "metric":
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

        # container_restart_count fires upward (>0), while health_check_status fires downward (<0.9)
        is_restart_counter = "restart" in metric_name.lower()
        window = self._windows[entity_key]
        window.append((envelope.occurred_at, val, envelope.event_id))
        self._prune_window(window, envelope.occurred_at)
        if len(window) < self.config.min_samples:
            return None

        recent = list(window)[-self.config.sustained_samples :]
        crit = self.config.critical_threshold
        warn = self.config.warning_threshold
        severity: SeverityLevel | None = None
        chosen_thresh: float | None = None

        if is_restart_counter:
            if val >= 3.0:
                severity = self.config.severity_critical
                chosen_thresh = 3.0
            elif val >= 1.0:
                severity = self.config.severity_warning
                chosen_thresh = 1.0
        else:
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
            observed_value=val,
            expected_value=chosen_thresh,
            threshold=chosen_thresh,
            deviation=round(val - chosen_thresh, 4),
            severity=severity,
            evidence_ids=[eid for _, _, eid in recent],
            explanation=(
                f"{self.config.name}: {metric_name}={val:.3f} violated {chosen_thresh:.3f} "
                f"across {len(recent)} sample(s)."
            ),
        )

    def _eval_log_pattern(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        if envelope.event_type != "log":
            return None
        payload = envelope.payload
        msg = str(payload.get("message") or "")
        sev_str = str(payload.get("severity") or "UNKNOWN").upper()
        if sev_str not in {"ERROR", "FATAL"} and not _CRITICAL_LOG_RE.search(msg):
            return None

        service = payload.get("service_name")
        host = payload.get("host")
        entity_key = f"{service or host or envelope.source}:log_pattern"
        window = self._windows[entity_key]
        window.append((envelope.occurred_at, 1.0, envelope.event_id))
        self._prune_window(window, envelope.occurred_at)

        count = float(len(window))
        crit = self.config.critical_threshold or 10.0
        warn = self.config.warning_threshold or 3.0
        severity: SeverityLevel | None = None
        chosen: float | None = None
        if count >= crit:
            severity = self.config.severity_critical
            chosen = crit
        elif count >= warn:
            severity = self.config.severity_warning
            chosen = warn

        if severity is None or chosen is None or self._in_cooldown(entity_key, envelope.occurred_at):
            return None

        self._last_fired[entity_key] = envelope.occurred_at
        return self._build_signal(
            envelope=envelope,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=None,
            observed_value=count,
            expected_value=chosen,
            threshold=chosen,
            deviation=count - chosen,
            severity=severity,
            evidence_ids=[eid for _, _, eid in list(window)[-10:]],
            explanation=(
                f"{self.config.name}: {int(count)} error/critical log events observed within "
                f"{self.config.window_seconds}s."
            ),
        )
