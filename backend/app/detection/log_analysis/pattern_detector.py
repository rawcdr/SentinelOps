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
        require_burst_or_repeat_for_fatal: bool = False,
        suppressed_normal_templates: set[str] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        self.template_repeat_threshold = template_repeat_threshold
        self.cooldown_seconds = cooldown_seconds
        self.require_burst_or_repeat_for_fatal = require_burst_or_repeat_for_fatal
        self.suppressed_normal_templates: set[str] = set(suppressed_normal_templates or set())
        self.templates = TemplateTracker()
        self.frequency = ErrorFrequencyTracker(
            window_seconds=window_seconds,
            burst_threshold=burst_threshold,
        )
        self._error_template_counts: dict[str, int] = defaultdict(int)
        self._last_fired: dict[str, datetime] = {}

    def fit_normal_templates(
        self,
        train_envelopes: list[TelemetryEnvelope],
        train_labels: list[bool],
        *,
        min_support: int = 3,
        max_anomaly_rate: float = 0.05,
    ) -> set[str]:
        """Learn persistently benign error/fatal templates strictly from training data."""
        if len(train_envelopes) != len(train_labels):
            raise ValueError("train_envelopes and train_labels lengths must match")
        totals: dict[str, int] = defaultdict(int)
        anom_counts: dict[str, int] = defaultdict(int)
        for env, is_anom in zip(train_envelopes, train_labels, strict=True):
            if env.event_type != "log":
                continue
            p = env.payload
            tid = str(p.get("template_id") or "")
            if not tid:
                tid, _ = extract_template(
                    str(p.get("message") or ""),
                    normalized_message=str(p.get("normalized_message") or "") or None,
                )
            totals[tid] += 1
            if is_anom:
                anom_counts[tid] += 1

        learned = {
            tid
            for tid, total in totals.items()
            if total >= min_support and (anom_counts[tid] / total) <= max_anomaly_rate
        }
        self.suppressed_normal_templates = learned
        return set(learned)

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
        is_suppressed_normal = tid in self.suppressed_normal_templates
        is_error = (has_error_sev or has_error_pattern) and not is_suppressed_normal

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
            elif sev_raw == "FATAL" and not self.require_burst_or_repeat_for_fatal:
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


class TemplateRarityLogDetector:
    """Training-fit template-rarity + severity-conditional log anomaly detector.

    Avoids flagging high-frequency benign FATAL/ERROR templates (learned on train split only)
    while scoring novel or train-anomalous templates and node-level error bursts.
    """

    detector_id = "log_template_rarity"
    version = "1.0.0"

    def __init__(self, *, score_threshold: float = 0.55) -> None:
        self.score_threshold = score_threshold
        self.normal_templates: set[str] = set()
        self.anomaly_templates: set[str] = set()
        self.template_anomaly_rate: dict[str, float] = {}
        self.is_fitted: bool = False

    def fit(self, train_envelopes: list[TelemetryEnvelope], train_labels: list[bool]) -> dict[str, int]:
        """Learn normal vs anomalous template statistics strictly from training data."""
        if len(train_envelopes) != len(train_labels):
            raise ValueError("train_envelopes and train_labels lengths must match")
        totals: dict[str, int] = defaultdict(int)
        anom_counts: dict[str, int] = defaultdict(int)
        for env, is_anom in zip(train_envelopes, train_labels, strict=True):
            if env.event_type != "log":
                continue
            p = env.payload
            tid = str(p.get("template_id") or "")
            if not tid:
                tid, _ = extract_template(
                    str(p.get("message") or ""),
                    normalized_message=str(p.get("normalized_message") or "") or None,
                )
            totals[tid] += 1
            if is_anom:
                anom_counts[tid] += 1

        self.normal_templates = set()
        self.anomaly_templates = set()
        self.template_anomaly_rate = {}
        for tid, cnt in totals.items():
            rate = anom_counts[tid] / cnt
            self.template_anomaly_rate[tid] = rate
            if cnt >= 2 and rate <= 0.05:
                self.normal_templates.add(tid)
            elif rate >= 0.50:
                self.anomaly_templates.add(tid)

        self.is_fitted = True
        return {
            "total_templates": len(totals),
            "normal_templates": len(self.normal_templates),
            "anomaly_templates": len(self.anomaly_templates),
        }

    def score(self, envelope: TelemetryEnvelope) -> tuple[float, DetectionSignal | None]:
        """Return (continuous_score, optional DetectionSignal) for a log envelope."""
        if envelope.event_type != "log":
            return 0.0, None
        p = envelope.payload
        raw_msg = str(p.get("message") or "")
        norm_msg = str(p.get("normalized_message") or "")
        sev_raw = str(p.get("severity") or "UNKNOWN").upper()
        tid = str(p.get("template_id") or "")
        if not tid:
            tid, _ = extract_template(raw_msg, normalized_message=norm_msg or None)

        has_pattern = bool(_ERROR_PATTERN_RE.search(raw_msg))
        if tid in self.normal_templates:
            base_score = 0.05
        elif tid in self.anomaly_templates:
            base_score = 0.95
        elif tid in self.template_anomaly_rate:
            base_score = max(0.15, self.template_anomaly_rate[tid])
        else:
            # Unseen template in test: score depends on severity/pattern signals
            if sev_raw in {"ERROR", "FATAL"} and has_pattern:
                base_score = 0.80
            elif sev_raw in {"ERROR", "FATAL"} or has_pattern:
                base_score = 0.65
            else:
                base_score = 0.30

        score = round(min(1.0, max(0.0, base_score)), 4)
        if score < self.score_threshold:
            return score, None

        service = p.get("service_name")
        host = p.get("host")
        entity = str(service or host or envelope.source)
        severity, sev_score = compute_severity(magnitude_ratio=score / max(self.score_threshold, 1e-6))
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0 if (service or host) else 0.75,
            independent_signals=1,
            correlation_strength=score,
        )
        sig = DetectionSignal(
            signal_id=build_deterministic_id(self.detector_id, envelope.event_id),
            event_id=envelope.event_id,
            detector_id=self.detector_id,
            detector_type="log",
            timestamp=envelope.occurred_at,
            service_name=str(service) if service else None,
            host=str(host) if host else None,
            resource_id=None,
            anomaly_type="log_template_rarity_anomaly",
            severity=severity,
            observed_value=score,
            expected_value=0.0,
            threshold=self.score_threshold,
            deviation=round(score - self.score_threshold, 4),
            confidence=conf,
            evidence_ids=[envelope.event_id],
            source_dataset=envelope.source,
            explanation=f"Template rarity detector flagged {entity} (template={tid}, score={score:.2f}).",
            metadata={
                "detector_version": self.version,
                "template_id": tid,
                "raw_severity": sev_raw,
                "severity_score": sev_score,
                "confidence_method": conf_method,
                "confidence_breakdown": breakdown,
            },
        )
        return score, sig
