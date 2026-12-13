"""Independent post-remediation checkers across Health, Metrics, Logs, Traces, and SLOs."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.database.base import ensure_utc
from app.recovery.baseline import RecoveryWindowManager
from app.recovery.models import RecoveryBaselineRecord
from app.recovery.schemas import (
    ObservationSourceType,
    ObservationStatus,
    RecoveryTelemetryBundle,
    ServiceHealthSnapshot,
    SLOPolicyConfig,
    VerificationWindowConfig,
)
from app.telemetry.schemas.envelope import TelemetryEnvelope

# Canonical threshold lookup mapping normalized metric names -> upper/lower bounds
_METRIC_DIRECTION_UPPER: frozenset[str] = frozenset(
    {
        "cpu_utilization",
        "cpu_pct",
        "memory_utilization",
        "memory_pct",
        "api_latency_ms",
        "latency_ms",
        "p95_latency_ms",
        "http_5xx_rate",
        "error_rate",
        "db_pool_utilization",
        "db_connections_pct",
        "disk_utilization",
    }
)


@dataclass(slots=True)
class CheckerObservation:
    """Intermediate normalized observation emitted by a single checker."""

    source_type: ObservationSourceType
    service_name: str
    metric_name: str
    observed_value: float | None
    expected_value: float | None
    threshold: float | None
    passed: bool | None
    status: ObservationStatus
    timestamp: datetime
    source_reference: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class CheckerSuiteOutput:
    """Combined observations and summary flags produced by all independent checkers."""

    observations: list[CheckerObservation] = field(default_factory=list)
    service_health_ok: dict[str, bool] = field(default_factory=dict)
    service_metrics_ok: dict[str, bool | None] = field(default_factory=dict)
    logs_ok: bool | None = None
    traces_ok: bool | None = None
    slo_ok: bool | None = None
    regression_detected: bool = False
    insufficient_data_reasons: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)


class HealthCheckRunner:
    """Checks service HTTP readiness, liveness, DB connectivity, and dependency health."""

    def evaluate(
        self,
        *,
        affected_services: list[str],
        snapshots: list[ServiceHealthSnapshot],
        dependency_map: dict[str, list[str]],
        db_reachable: bool,
        now: datetime,
    ) -> tuple[list[CheckerObservation], dict[str, bool]]:
        by_svc: dict[str, ServiceHealthSnapshot] = {s.service_name: s for s in snapshots}
        observations: list[CheckerObservation] = []
        service_ok: dict[str, bool] = {}

        for svc in affected_services:
            snap = by_svc.get(svc)
            if snap is None:
                service_ok[svc] = False
                observations.append(
                    CheckerObservation(
                        source_type="health",
                        service_name=svc,
                        metric_name="multi_signal_health",
                        observed_value=0.0,
                        expected_value=1.0,
                        threshold=1.0,
                        passed=False,
                        status="MISSING",
                        timestamp=now,
                        source_reference=f"health_probe:{svc}",
                        details={"reason": "No post-remediation health snapshot available"},
                    )
                )
                continue

            deps = dependency_map.get(svc, [])
            unhealthy_deps = list(snap.failed_dependencies)
            for dep in deps:
                dep_snap = by_svc.get(dep)
                if (
                    dep_snap is not None
                    and not (
                        dep_snap.http_ok and dep_snap.readiness_ok and dep_snap.liveness_ok and dep_snap.db_connected
                    )
                    and dep not in unhealthy_deps
                ):
                    unhealthy_deps.append(dep)

            # Never treat a single successful HTTP check as full proof of recovery
            all_checks_ok = (
                snap.http_ok
                and snap.readiness_ok
                and snap.liveness_ok
                and snap.db_connected
                and snap.dependencies_healthy
                and not unhealthy_deps
                and snap.restart_stable
                and db_reachable
            )
            service_ok[svc] = all_checks_ok
            status: ObservationStatus = "HEALTHY" if all_checks_ok else ("DEGRADED" if snap.http_ok else "FAILED")
            observations.append(
                CheckerObservation(
                    source_type="health",
                    service_name=svc,
                    metric_name="multi_signal_health",
                    observed_value=1.0 if all_checks_ok else 0.0,
                    expected_value=1.0,
                    threshold=1.0,
                    passed=all_checks_ok,
                    status=status,
                    timestamp=ensure_utc(snap.checked_at) or now,
                    source_reference=f"health_probe:{svc}",
                    details={
                        "http_ok": snap.http_ok,
                        "readiness_ok": snap.readiness_ok,
                        "liveness_ok": snap.liveness_ok,
                        "db_connected": snap.db_connected,
                        "platform_db_reachable": db_reachable,
                        "dependencies_healthy": snap.dependencies_healthy and not unhealthy_deps,
                        "failed_dependencies": unhealthy_deps,
                        "restart_stable": snap.restart_stable,
                        "single_http_check_insufficient": True,
                    },
                )
            )
        return observations, service_ok


class MetricRecoveryChecker:
    """Evaluates post-remediation metrics, sustained recovery, regression, and baselines."""

    @staticmethod
    def _threshold_for(metric_name: str, slo: SLOPolicyConfig, expected: dict[str, Any]) -> tuple[float, bool]:
        lower = metric_name.lower()
        if metric_name in expected and isinstance(expected[metric_name], int | float):
            return float(expected[metric_name]), lower not in {"availability", "service_availability", "throughput_rps"}
        if "cpu" in lower:
            return slo.cpu_utilization_max, True
        if "mem" in lower:
            return slo.memory_utilization_max, True
        if "latency" in lower or "duration" in lower:
            return slo.p95_latency_ms, True
        if "5xx" in lower or "error_rate" in lower:
            return slo.error_rate_target, True
        if "pool" in lower or "db_conn" in lower:
            return slo.db_pool_utilization_max, True
        if "disk" in lower:
            return slo.disk_utilization_max, True
        if "avail" in lower:
            return slo.availability_target, False
        if "throughput" in lower or "request_rate" in lower:
            return 1.0, False
        return 85.0, lower in _METRIC_DIRECTION_UPPER or True

    def evaluate(
        self,
        *,
        affected_services: list[str],
        envelopes: list[TelemetryEnvelope],
        window_cfg: VerificationWindowConfig,
        slo: SLOPolicyConfig,
        expected_conditions: dict[str, Any],
        baseline: RecoveryBaselineRecord | None,
        now: datetime,
    ) -> tuple[list[CheckerObservation], dict[str, bool | None], bool, list[str], list[str]]:
        grouped: dict[tuple[str, str], list[tuple[datetime, float, str]]] = defaultdict(list)
        evidence_ids: list[str] = []
        for env in envelopes:
            if env.event_type != "metric":
                continue
            payload = env.payload
            svc = str(payload.get("service_name") or "").strip()
            m_name = str(payload.get("metric_name") or "").strip()
            raw_val = payload.get("metric_value")
            if not svc or not m_name or raw_val is None:
                continue
            if affected_services and svc not in affected_services:
                continue
            ts = ensure_utc(env.occurred_at) or now
            grouped[(svc, m_name)].append((ts, float(raw_val), env.event_id))
            evidence_ids.append(env.event_id)

        observations: list[CheckerObservation] = []
        svc_outcomes: dict[str, list[bool | None]] = defaultdict(list)
        regression_detected = False
        insufficient_reasons: list[str] = []

        for (svc, metric_name), points in sorted(grouped.items()):
            points.sort(key=lambda item: item[0])
            timestamps = [p[0] for p in points]
            values = [p[1] for p in points]
            refs = [p[2] for p in points]

            threshold, is_upper_bound = self._threshold_for(metric_name, slo, expected_conditions)
            flags = [(v <= threshold if is_upper_bound else v >= threshold) for v in values]

            win = RecoveryWindowManager.evaluate_series_tail(timestamps, flags, window_cfg)
            tail_vals = values[-window_cfg.min_samples :]
            tail_avg = round(sum(tail_vals) / max(1, len(tail_vals)), 4)

            # Explicit temporary recovery followed by regression detection:
            # Look for >=2 healthy consecutive readings followed later by an unhealthy reading at tail.
            had_healthy_streak = False
            consecutive_ok = 0
            regressed_here = False
            for ok in flags[:-1]:
                if ok:
                    consecutive_ok += 1
                    if consecutive_ok >= 2:
                        had_healthy_streak = True
                else:
                    consecutive_ok = 0
            if had_healthy_streak and not flags[-1]:
                regressed_here = True
                regression_detected = True

            baseline_val = (
                baseline.baseline_value
                if baseline is not None and baseline.service_name == svc and baseline.metric_name == metric_name
                else None
            )

            passed: bool | None
            status: ObservationStatus
            if not win.sufficient_samples:
                passed = None
                status = "INSUFFICIENT"
                insufficient_reasons.append(f"{svc}/{metric_name}: {win.reason}")
            elif regressed_here:
                passed = False
                status = "DEGRADED"
            elif win.sustained_healthy and flags[-1]:
                passed = True
                status = "HEALTHY"
            else:
                passed = False
                status = "FAILED" if not flags[-1] else "DEGRADED"

            svc_outcomes[svc].append(passed)
            observations.append(
                CheckerObservation(
                    source_type="metric",
                    service_name=svc,
                    metric_name=metric_name,
                    observed_value=tail_avg,
                    expected_value=baseline_val if baseline_val is not None else threshold,
                    threshold=threshold,
                    passed=passed,
                    status=status,
                    timestamp=timestamps[-1],
                    source_reference=refs[-1],
                    details={
                        "sample_count": len(values),
                        "tail_mean": tail_avg,
                        "latest_value": values[-1],
                        "regression_detected": regressed_here,
                        "sustained_seconds": win.sustained_seconds,
                        "window_reason": win.reason,
                        "baseline_value": baseline_val,
                    },
                )
            )

        svc_summary: dict[str, bool | None] = {}
        for svc in affected_services:
            res_list = svc_outcomes.get(svc)
            if not res_list:
                svc_summary[svc] = None
                insufficient_reasons.append(f"{svc}: no post-remediation metric samples")
            elif any(r is False for r in res_list):
                svc_summary[svc] = False
            elif any(r is None for r in res_list):
                svc_summary[svc] = None
            else:
                svc_summary[svc] = True
        return observations, svc_summary, regression_detected, insufficient_reasons, evidence_ids


class LogRecoveryChecker:
    """Evaluates error frequency, critical patterns, recovery messages & telemetry outage guard."""

    _CRITICAL_TOKENS = ("exception", "fatal", "panic", "timeout", "connection refused", "oom", "traceback")

    def evaluate(
        self,
        *,
        affected_services: list[str],
        envelopes: list[TelemetryEnvelope],
        telemetry_healthy: bool,
        require_logs: bool,
        now: datetime,
    ) -> tuple[list[CheckerObservation], bool | None, list[str]]:
        if not telemetry_healthy:
            obs = CheckerObservation(
                source_type="log",
                service_name=affected_services[0] if affected_services else "platform",
                metric_name="log_telemetry_availability",
                observed_value=0.0,
                expected_value=1.0,
                threshold=1.0,
                passed=None,
                status="MISSING",
                timestamp=now,
                source_reference="telemetry:logs:unhealthy",
                details={"reason": "Telemetry unhealthy; absence of error logs cannot verify recovery"},
            )
            return [obs], None, []

        log_envs = [e for e in envelopes if e.event_type == "log"]
        if not log_envs:
            if not require_logs:
                return [], True, []
            return (
                [
                    CheckerObservation(
                        source_type="log",
                        service_name=affected_services[0] if affected_services else "platform",
                        metric_name="error_log_count",
                        observed_value=None,
                        expected_value=0.0,
                        threshold=0.0,
                        passed=None,
                        status="INSUFFICIENT",
                        timestamp=now,
                        source_reference="logs:empty",
                        details={"reason": "No post-remediation log samples available"},
                    )
                ],
                None,
                [],
            )

        by_svc: dict[str, list[TelemetryEnvelope]] = defaultdict(list)
        ev_ids: list[str] = []
        for env in log_envs:
            svc = str(env.payload.get("service_name") or "unknown")
            by_svc[svc].append(env)
            ev_ids.append(env.event_id)

        observations: list[CheckerObservation] = []
        all_ok = True
        for svc, items in sorted(by_svc.items()):
            items.sort(key=lambda e: ensure_utc(e.occurred_at) or now)
            err_cnt = 0
            crit_cnt = 0
            for item in items:
                sev = str(item.payload.get("severity") or "").upper()
                msg = str(item.payload.get("message") or "").lower()
                is_err = sev in {"ERROR", "CRITICAL", "FATAL"} or item.payload.get("anomaly_label") == 1
                if is_err:
                    err_cnt += 1
                if sev in {"CRITICAL", "FATAL"} or any(tok in msg for tok in self._CRITICAL_TOKENS):
                    crit_cnt += 1
            err_rate = round(err_cnt / len(items), 4)
            passed = crit_cnt == 0 and err_rate <= 0.10
            if not passed:
                all_ok = False
            observations.append(
                CheckerObservation(
                    source_type="log",
                    service_name=svc,
                    metric_name="error_log_ratio",
                    observed_value=err_rate,
                    expected_value=0.0,
                    threshold=0.10,
                    passed=passed,
                    status="HEALTHY" if passed else "FAILED",
                    timestamp=ensure_utc(items[-1].occurred_at) or now,
                    source_reference=items[-1].event_id,
                    details={"total_logs": len(items), "error_logs": err_cnt, "critical_patterns": crit_cnt},
                )
            )
        return observations, all_ok, ev_ids


class TraceRecoveryChecker:
    """Evaluates distributed trace latency, slow spans, and error spans."""

    def evaluate(
        self,
        *,
        affected_services: list[str],
        envelopes: list[TelemetryEnvelope],
        slo: SLOPolicyConfig,
        require_traces: bool,
        now: datetime,
    ) -> tuple[list[CheckerObservation], bool | None, list[str]]:
        trace_envs = [e for e in envelopes if e.event_type == "trace"]
        if not trace_envs:
            if not require_traces:
                return [], True, []
            return (
                [
                    CheckerObservation(
                        source_type="trace",
                        service_name=affected_services[0] if affected_services else "platform",
                        metric_name="trace_p95_latency_ms",
                        observed_value=None,
                        expected_value=slo.p95_latency_ms,
                        threshold=slo.p95_latency_ms,
                        passed=None,
                        status="INSUFFICIENT",
                        timestamp=now,
                        source_reference="traces:empty",
                        details={"reason": "No post-remediation trace spans available"},
                    )
                ],
                None,
                [],
            )

        by_svc: dict[str, list[TelemetryEnvelope]] = defaultdict(list)
        ev_ids: list[str] = []
        for env in trace_envs:
            svc = str(env.payload.get("service_name") or "unknown")
            by_svc[svc].append(env)
            ev_ids.append(env.event_id)

        observations: list[CheckerObservation] = []
        all_ok = True
        for svc, items in sorted(by_svc.items()):
            durs = sorted(float(item.payload.get("duration_ms") or 0.0) for item in items)
            err_spans = sum(1 for item in items if str(item.payload.get("status") or "").upper() == "ERROR")
            p95_idx = min(len(durs) - 1, int(0.95 * (len(durs) - 1)))
            p95 = round(durs[p95_idx], 3)
            err_ratio = round(err_spans / len(items), 4)
            passed = p95 <= slo.p95_latency_ms and err_ratio <= slo.error_rate_target
            if not passed:
                all_ok = False
            observations.append(
                CheckerObservation(
                    source_type="trace",
                    service_name=svc,
                    metric_name="trace_p95_latency_ms",
                    observed_value=p95,
                    expected_value=slo.p95_latency_ms,
                    threshold=slo.p95_latency_ms,
                    passed=passed,
                    status="HEALTHY" if passed else "FAILED",
                    timestamp=ensure_utc(items[-1].occurred_at) or now,
                    source_reference=items[-1].event_id,
                    details={"span_count": len(items), "error_spans": err_spans, "error_ratio": err_ratio},
                )
            )
        return observations, all_ok, ev_ids


class SLORecoveryChecker:
    """Evaluates explicit availability, latency, and error-rate SLO targets with min sample checks."""

    def evaluate(
        self,
        *,
        affected_services: list[str],
        snapshots: list[ServiceHealthSnapshot],
        envelopes: list[TelemetryEnvelope],
        slo: SLOPolicyConfig,
        now: datetime,
    ) -> tuple[list[CheckerObservation], bool | None]:
        observations: list[CheckerObservation] = []
        by_snap = {s.service_name: s for s in snapshots}
        by_svc_metrics: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))

        for env in envelopes:
            if env.event_type != "metric":
                continue
            svc = str(env.payload.get("service_name") or "")
            m_name = str(env.payload.get("metric_name") or "").lower()
            raw = env.payload.get("metric_value")
            if svc and raw is not None:
                by_svc_metrics[svc][m_name].append(float(raw))

        overall: bool | None = True
        for svc in affected_services:
            snap = by_snap.get(svc)
            metrics = by_svc_metrics.get(svc, {})
            lat_series = (
                metrics.get("api_latency_ms") or metrics.get("p95_latency_ms") or metrics.get("latency_ms") or []
            )
            err_series = metrics.get("http_5xx_rate") or metrics.get("error_rate") or []
            avail_series = metrics.get("availability") or metrics.get("service_availability") or []

            avail = (
                sum(avail_series) / len(avail_series)
                if avail_series
                else (snap.availability_ratio if snap is not None and snap.availability_ratio is not None else None)
            )
            lat_ok = (
                (max(lat_series[-slo.min_samples :]) <= slo.p95_latency_ms)
                if len(lat_series) >= slo.min_samples
                else None
            )
            err_ok = (
                (max(err_series[-slo.min_samples :]) <= slo.error_rate_target)
                if len(err_series) >= slo.min_samples
                else None
            )
            avail_ok = (avail >= slo.availability_target) if avail is not None else None

            checks = [c for c in (avail_ok, lat_ok, err_ok) if c is not None]
            passed: bool | None
            status: ObservationStatus
            if not checks or (len(lat_series) == 0 and len(err_series) == 0 and len(avail_series) == 0):
                passed = None
                status = "INSUFFICIENT"
                if overall is True:
                    overall = None
            elif any(c is False for c in checks) or lat_ok is False or err_ok is False or avail_ok is False:
                passed = False
                status = "FAILED"
                overall = False
            else:
                # Require at least availability + either latency or error samples >= min_samples
                sufficient = (avail_ok is True) and (lat_ok is True or err_ok is True)
                if not sufficient:
                    passed = None
                    status = "INSUFFICIENT"
                    if overall is True:
                        overall = None
                else:
                    passed = True
                    status = "HEALTHY"

            observations.append(
                CheckerObservation(
                    source_type="slo",
                    service_name=svc,
                    metric_name=slo.policy_id,
                    observed_value=round(float(avail), 4) if avail is not None else None,
                    expected_value=slo.availability_target,
                    threshold=slo.availability_target,
                    passed=passed,
                    status=status,
                    timestamp=now,
                    source_reference=f"slo:{slo.policy_id}:{svc}",
                    details={
                        "availability": avail,
                        "availability_target": slo.availability_target,
                        "p95_latency_target_ms": slo.p95_latency_ms,
                        "error_rate_target": slo.error_rate_target,
                        "lat_samples": len(lat_series),
                        "err_samples": len(err_series),
                        "min_samples": slo.min_samples,
                    },
                )
            )
        return observations, overall


def run_independent_checkers(
    *,
    affected_services: list[str],
    bundle: RecoveryTelemetryBundle,
    dependency_map: dict[str, list[str]],
    db_reachable: bool,
    window_cfg: VerificationWindowConfig,
    slo_cfg: SLOPolicyConfig,
    expected_conditions: dict[str, Any],
    baseline: RecoveryBaselineRecord | None,
) -> CheckerSuiteOutput:
    """Execute all deterministic multi-source verification checks without LLM involvement."""
    now = datetime.now(UTC)
    health_runner = HealthCheckRunner()
    metric_checker = MetricRecoveryChecker()
    log_checker = LogRecoveryChecker()
    trace_checker = TraceRecoveryChecker()
    slo_checker = SLORecoveryChecker()

    h_obs, svc_h_ok = health_runner.evaluate(
        affected_services=affected_services,
        snapshots=bundle.service_health,
        dependency_map=dependency_map,
        db_reachable=db_reachable,
        now=now,
    )
    m_obs, svc_m_ok, regressed, insuff, m_evs = metric_checker.evaluate(
        affected_services=affected_services,
        envelopes=bundle.envelopes,
        window_cfg=window_cfg,
        slo=slo_cfg,
        expected_conditions=expected_conditions,
        baseline=baseline,
        now=now,
    )
    l_obs, logs_ok, l_evs = log_checker.evaluate(
        affected_services=affected_services,
        envelopes=bundle.envelopes,
        telemetry_healthy=bundle.telemetry_healthy,
        require_logs=window_cfg.require_logs,
        now=now,
    )
    t_obs, traces_ok, t_evs = trace_checker.evaluate(
        affected_services=affected_services,
        envelopes=bundle.envelopes,
        slo=slo_cfg,
        require_traces=window_cfg.require_traces,
        now=now,
    )
    s_obs, slo_ok = slo_checker.evaluate(
        affected_services=affected_services,
        snapshots=bundle.service_health,
        envelopes=bundle.envelopes,
        slo=slo_cfg,
        now=now,
    )

    all_obs = [*h_obs, *m_obs, *l_obs, *t_obs, *s_obs]
    all_ev_ids = list(dict.fromkeys([*m_evs, *l_evs, *t_evs]))
    return CheckerSuiteOutput(
        observations=all_obs,
        service_health_ok=svc_h_ok,
        service_metrics_ok=svc_m_ok,
        logs_ok=logs_ok,
        traces_ok=traces_ok,
        slo_ok=slo_ok,
        regression_detected=regressed,
        insufficient_data_reasons=insuff,
        evidence_ids=all_ev_ids,
    )
