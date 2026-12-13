"""Deterministic log pattern, severity, template-repeat, and burst detector."""

import re
from collections import defaultdict
from datetime import datetime

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.log_analysis.frequency_detector import ErrorFrequencyTracker
from app.detection.log_analysis.template_analysis import TemplateTracker, extract_template
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity
from app.telemetry.schemas.envelope import TelemetryEnvelope

_ERROR_PATTERN_RE = re.compile(
    r"(exception|traceback|timeout|timed\s+out|connection\s+refused|pool\s+exhausted|"
    r"outofmemory|oom|fatal|panic|unavailable|502|503|500|failed|error)",
    re.IGNORECASE,
)


class LogPatternDetector:
    """Detects abnormal log severities, repeated exceptions, bursts, and novel error templates."""

    detector_id = "log_pattern_analyzer"
    version = "1.0.0"

    def __init__(
        self,
        *,
        window_seconds: int = 60,
        burst_threshold: int = 5,
        template_repeat_threshold: int = 3,
        cooldown_seconds: int = 30,
    ) -> None:
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        self.template_repeat_threshold = template_repeat_threshold
        self.cooldown_seconds = cooldown_seconds
        self.templates = TemplateTracker()
        self.frequency = ErrorFrequencyTracker(
            window_seconds=window_seconds,
            burst_threshold=burst_threshold,
        )
        self._error_template_counts: dict[str, int] = defaultdict(int)
        self._last_fired: dict[str, datetime] = {}

    def evaluate(self, envelope: TelemetryEnvelope) -> DetectionSignal | None:
        """Analyze a CanonicalLogEvent payload safely as untrusted text."""
        if envelope.event_type != "log":
            return None

        payload = envelope.payload
        raw_msg = str(payload.get("message") or "")
        norm_msg = str(payload.get("normalized_message") or "")
        sev_raw = str(payload.get("severity") or "UNKNOWN").upper()
        service = payload.get("service_name")
        host = payload.get("host")
        entity = str(service or host or envelope.source)

        tid = str(payload.get("template_id") or "")
        if not tid:
            tid, _ = extract_template(raw_msg, normalized_message=norm_msg or None)
        t_count, is_novel_tpl = self.templates.observe(tid)

        has_error_sev = sev_raw in {"ERROR", "FATAL"}
        has_error_pattern = bool(_ERROR_PATTERN_RE.search(raw_msg))
        is_error = has_error_sev or has_error_pattern

        burst_count, burst_triggered, burst_ids = self.frequency.observe(
            entity=entity,
            ts=envelope.occurred_at,
            event_id=envelope.event_id,
            is_error=is_error,
        )

        if not is_error and not is_novel_tpl:
            return None

        anomaly_type = "log_error_pattern"
        reason = "Error log pattern matched"
        if is_error:
            self._error_template_counts[f"{entity}:{tid}"] += 1
            rep_count = self._error_template_counts[f"{entity}:{tid}"]
            if burst_triggered:
                anomaly_type = "log_error_burst"
                reason = f"{burst_count} error logs in {self.window_seconds}s on {entity}"
            elif rep_count >= self.template_repeat_threshold:
                anomaly_type = "log_repeated_exception"
                reason = f"Error template {tid} repeated {rep_count} times on {entity}"
            elif sev_raw == "FATAL":
                anomaly_type = "log_fatal_event"
                reason = f"FATAL severity log observed on {entity}"
            else:
                return None
        elif is_novel_tpl and t_count == 1:
            # Purely novel INFO template during normal operation is low signal unless pattern matches
            return None
        else:
            return None

        cd_key = f"{entity}:{anomaly_type}"
        last = self._last_fired.get(cd_key)
        if last is not None and (envelope.occurred_at - last).total_seconds() < self.cooldown_seconds:
            return None
        self._last_fired[cd_key] = envelope.occurred_at

        mag = max(1.0, float(burst_count) / max(1, self.burst_threshold))
        severity, sev_score = compute_severity(
            magnitude_ratio=mag,
            error_rate=0.25 if sev_raw == "FATAL" else 0.10,
            floor_severity="HIGH" if sev_raw == "FATAL" else "MEDIUM",
        )
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0 if service else 0.75,
            independent_signals=1,
            correlation_strength=min(1.0, burst_count / max(2, self.burst_threshold)),
        )
        return DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, envelope.event_id, anomaly_type),
            event_id=envelope.event_id,
            detector_id=self.detector_id,
            detector_type="log",
            timestamp=envelope.occurred_at,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=None,
            anomaly_type=anomaly_type,
            severity=severity,
            observed_value=float(burst_count),
            expected_value=float(self.burst_threshold),
            threshold=float(self.burst_threshold),
            deviation=float(burst_count - self.burst_threshold),
            confidence=conf,
            evidence_ids=burst_ids or [envelope.event_id],
            source_dataset=envelope.source,
            explanation=f"{reason} (template={tid}, raw_severity={sev_raw}).",
            metadata={
                "detector_version": self.version,
                "template_id": tid,
                "raw_severity": sev_raw,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
