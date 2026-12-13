"""Baseline capture, compatibility validation, and recovery window management."""

import math
import statistics
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.database.base import ensure_utc
from app.recovery.models import RecoveryBaselineRecord
from app.recovery.schemas import BaselineCaptureInput, BaselineQuality, VerificationWindowConfig


@dataclass(slots=True)
class WindowEvaluation:
    """Evaluation of observation window sufficiency and timeout boundaries."""

    within_max_duration: bool
    sufficient_samples: bool
    sustained_healthy: bool
    sustained_seconds: float
    sample_count: int
    reason: str


class BaselineManager:
    """Captures, stores, and validates pre-remediation metric baselines."""

    @staticmethod
    def _aggregate(values: list[float], method: str) -> float:
        if not values:
            return 0.0
        if method == "median":
            return float(statistics.median(values))
        if method == "p95":
            ordered = sorted(values)
            idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
            return float(ordered[idx])
        return float(sum(values) / len(values))

    def capture_baseline(
        self,
        session: Session,
        inp: BaselineCaptureInput,
        *,
        min_samples: int = 3,
    ) -> RecoveryBaselineRecord:
        """Persist a baseline snapshot with explicit quality classification."""
        now = datetime.now(UTC)
        w_start = ensure_utc(inp.window_start) or now
        w_end = ensure_utc(inp.window_end) or now

        quality: BaselineQuality = "VALID"
        clean_vals = [float(v) for v in inp.values if isinstance(v, int | float) and math.isfinite(float(v))]

        if len(clean_vals) != len(inp.values) or w_end <= w_start or any(v < 0.0 for v in clean_vals):
            quality = "UNRELIABLE"
        elif len(clean_vals) < min_samples:
            quality = "INSUFFICIENT"

        agg_val = round(self._aggregate(clean_vals, inp.aggregation_method), 4)
        rec = RecoveryBaselineRecord(
            incident_id=inp.incident_id,
            service_name=inp.service_name,
            environment=inp.environment,
            metric_name=inp.metric_name,
            baseline_value=agg_val,
            aggregation_method=inp.aggregation_method,
            sample_count=len(clean_vals),
            window_start=w_start,
            window_end=w_end,
            source_references=list(inp.source_references),
            quality_status=quality,
            expires_at=now + timedelta(seconds=inp.ttl_seconds),
            created_at=now,
        )
        session.add(rec)
        session.flush()
        return rec

    @staticmethod
    def validate_compatibility(
        baseline: RecoveryBaselineRecord | None,
        *,
        expected_services: list[str],
        expected_environment: str,
        min_samples: int = 3,
    ) -> tuple[bool, str]:
        """Ensure an explicitly attached baseline is valid, fresh, and service/env compatible."""
        if baseline is None:
            return False, "baseline_record_not_found"
        if baseline.quality_status != "VALID":
            return False, f"baseline_unreliable_quality:{baseline.quality_status}"
        exp = ensure_utc(baseline.expires_at)
        if exp is None or exp <= datetime.now(UTC):
            return False, "baseline_expired"
        if baseline.sample_count < min_samples:
            return False, f"baseline_insufficient_samples:{baseline.sample_count}<{min_samples}"
        if expected_services and baseline.service_name not in expected_services:
            return (
                False,
                f"baseline_incompatible_service:{baseline.service_name} not in {expected_services}",
            )
        if baseline.environment != expected_environment:
            return (
                False,
                f"baseline_incompatible_environment:{baseline.environment}!={expected_environment}",
            )
        return True, f"baseline_valid:{baseline.service_name}:{baseline.metric_name}={baseline.baseline_value}"


class RecoveryWindowManager:
    """Evaluates whether post-remediation telemetry spans required samples and sustained health duration."""

    @staticmethod
    def evaluate_series_tail(
        timestamps: list[datetime],
        healthy_flags: list[bool],
        config: VerificationWindowConfig,
        *,
        elapsed_seconds: float | None = None,
    ) -> WindowEvaluation:
        n = len(timestamps)
        within_timeout = elapsed_seconds is None or elapsed_seconds <= config.max_duration_seconds
        if not within_timeout:
            return WindowEvaluation(
                within_max_duration=False,
                sufficient_samples=n >= config.min_samples,
                sustained_healthy=False,
                sustained_seconds=0.0,
                sample_count=n,
                reason=f"Verification elapsed {elapsed_seconds}s exceeded max_duration {config.max_duration_seconds}s",
            )

        if n < config.min_samples:
            return WindowEvaluation(
                within_max_duration=True,
                sufficient_samples=False,
                sustained_healthy=False,
                sustained_seconds=0.0,
                sample_count=n,
                reason=f"Insufficient observation samples ({n} < {config.min_samples})",
            )

        # Measure trailing consecutive healthy span
        tail_count = 0
        for ok in reversed(healthy_flags):
            if not ok:
                break
            tail_count += 1

        if tail_count < config.min_samples:
            return WindowEvaluation(
                within_max_duration=True,
                sufficient_samples=True,
                sustained_healthy=False,
                sustained_seconds=0.0,
                sample_count=n,
                reason=f"Trailing healthy samples ({tail_count}) below required min_samples ({config.min_samples})",
            )

        tail_start_idx = n - tail_count
        t_start = ensure_utc(timestamps[tail_start_idx])
        t_end = ensure_utc(timestamps[-1])
        span_s = max(0.0, (t_end - t_start).total_seconds()) if (t_start and t_end) else 0.0
        sustained_ok = span_s >= config.min_sustained_seconds or config.min_sustained_seconds == 0.0
        return WindowEvaluation(
            within_max_duration=True,
            sufficient_samples=True,
            sustained_healthy=sustained_ok,
            sustained_seconds=round(span_s, 3),
            sample_count=n,
            reason=(
                f"Sustained healthy tail for {span_s:.1f}s ({tail_count} samples)"
                if sustained_ok
                else f"Healthy tail {span_s:.1f}s shorter than min_sustained_seconds {config.min_sustained_seconds}s"
            ),
        )
