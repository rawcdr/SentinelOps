"""Deterministic Synthetic Recovery Scenarios (SRE-R01 through SRE-R10)."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.recovery.schemas import (
    RecoveryStatus,
    RecoveryTelemetryBundle,
    ServiceHealthSnapshot,
    VerificationWindowConfig,
)
from app.telemetry.schemas.envelope import TelemetryEnvelope


@dataclass(slots=True)
class SyntheticRecoveryScenario:
    """Isolated post-remediation recovery benchmark scenario keeping ground truth separate."""

    scenario_id: str
    name: str
    expected_status: RecoveryStatus
    affected_services: list[str]
    telemetry: RecoveryTelemetryBundle | None
    window_config: VerificationWindowConfig = field(default_factory=VerificationWindowConfig)
    create_invalid_baseline: bool = False
    baseline_service: str = "checkout-service"
    expected_incident_resolved: bool = False
    description: str = ""


def _m_env(
    sid: str,
    idx: int,
    ts: datetime,
    service: str,
    metric_name: str,
    value: float,
) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=f"{sid}-m-{service}-{metric_name}-{idx}",
        event_type="metric",
        occurred_at=ts,
        ingested_at=ts,
        source="simulator",
        correlation_id=sid,
        payload={
            "metric_id": f"{sid}-mid-{service}-{metric_name}-{idx}",
            "metric_name": metric_name,
            "metric_value": value,
            "service_name": service,
            "unit": "ms"
            if "latency" in metric_name
            else ("%" if "cpu" in metric_name or "mem" in metric_name or "pool" in metric_name else "ratio"),
        },
    )


def _l_env(sid: str, idx: int, ts: datetime, service: str, severity: str, msg: str) -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=f"{sid}-l-{service}-{idx}",
        event_type="log",
        occurred_at=ts,
        ingested_at=ts,
        source="simulator",
        correlation_id=sid,
        payload={
            "service_name": service,
            "severity": severity,
            "message": msg,
            "anomaly_label": 1 if severity in {"ERROR", "CRITICAL"} else 0,
        },
    )


def _t_env(sid: str, idx: int, ts: datetime, service: str, duration_ms: float, status: str = "OK") -> TelemetryEnvelope:
    return TelemetryEnvelope(
        event_id=f"{sid}-t-{service}-{idx}",
        event_type="trace",
        occurred_at=ts,
        ingested_at=ts,
        source="simulator",
        correlation_id=sid,
        payload={
            "trace_id": f"{sid}-tr-{idx}",
            "span_id": f"{sid}-sp-{idx}",
            "service_name": service,
            "operation_name": "HTTP POST /checkout",
            "duration_ms": duration_ms,
            "status": status,
        },
    )


def build_synthetic_recovery_scenarios() -> list[SyntheticRecoveryScenario]:
    """Generate SRE-R01..SRE-R10 scenarios with ground-truth expected recovery verdicts."""
    t0 = datetime(2026, 12, 13, 14, 0, 0, tzinfo=UTC)
    times = [t0 + timedelta(seconds=30 * i) for i in range(4)]
    fast_win = VerificationWindowConfig(min_samples=3, min_sustained_seconds=60.0, max_duration_seconds=300.0)

    def healthy_envs(
        sid: str, svc: str, *, cpus: list[float], lats: list[float], errs: list[float]
    ) -> list[TelemetryEnvelope]:
        out: list[TelemetryEnvelope] = []
        for i, ts in enumerate(times):
            out.append(_m_env(sid, i, ts, svc, "cpu_utilization", cpus[i]))
            out.append(_m_env(sid, i, ts, svc, "api_latency_ms", lats[i]))
            out.append(_m_env(sid, i, ts, svc, "http_5xx_rate", errs[i]))
            out.append(_l_env(sid, i, ts, svc, "INFO", f"{svc} heartbeat steady"))
            out.append(_t_env(sid, i, ts, svc, lats[i], "OK"))
        return out

    # SRE-R01: Successful service restart and sustained recovery
    r01_envs = healthy_envs(
        "SRE-R01",
        "checkout-service",
        cpus=[32.0, 28.0, 26.0, 25.0],
        lats=[115.0, 108.0, 102.0, 98.0],
        errs=[0.002, 0.001, 0.001, 0.0],
    )
    sre_r01 = SyntheticRecoveryScenario(
        scenario_id="SRE-R01",
        name="Successful service restart and sustained recovery",
        expected_status="RECOVERED",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.999)],
            envelopes=r01_envs,
        ),
        window_config=fast_win,
        expected_incident_resolved=True,
        description="Sustained CPU, latency, error rate, logs, traces, and SLO recovery across 90s.",
    )

    # SRE-R02: Service restart succeeds but latency remains high
    r02_envs = healthy_envs(
        "SRE-R02",
        "checkout-service",
        cpus=[35.0, 34.0, 33.0, 32.0],
        lats=[680.0, 720.0, 690.0, 710.0],
        errs=[0.005, 0.004, 0.004, 0.005],
    )
    sre_r02 = SyntheticRecoveryScenario(
        scenario_id="SRE-R02",
        name="Service restart succeeds but latency remains high",
        expected_status="NOT_RECOVERED",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.995)],
            envelopes=r02_envs,
        ),
        window_config=fast_win,
        description="HTTP/CPU healthy, but API & trace latency > 350ms threshold.",
    )

    # SRE-R03: Service is healthy (http_ok=True) but database dependency remains unavailable
    r03_envs = healthy_envs(
        "SRE-R03",
        "payment-service",
        cpus=[28.0, 29.0, 27.0, 26.0],
        lats=[140.0, 130.0, 125.0, 120.0],
        errs=[0.001, 0.001, 0.0, 0.0],
    )
    sre_r03 = SyntheticRecoveryScenario(
        scenario_id="SRE-R03",
        name="Service healthy but database dependency unavailable",
        expected_status="NOT_RECOVERED",
        affected_services=["payment-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[
                ServiceHealthSnapshot(
                    service_name="payment-service",
                    http_ok=True,
                    db_connected=False,
                    dependencies_healthy=False,
                    failed_dependencies=["postgres-db"],
                    availability_ratio=0.995,
                )
            ],
            envelopes=r03_envs,
        ),
        window_config=fast_win,
        description="Single HTTP check succeeds while downstream postgres-db dependency fails.",
    )

    # SRE-R04: Error rate remains above threshold
    r04_envs = healthy_envs(
        "SRE-R04",
        "payment-service",
        cpus=[38.0, 36.0, 35.0, 34.0],
        lats=[180.0, 170.0, 160.0, 165.0],
        errs=[0.12, 0.14, 0.11, 0.15],
    )
    sre_r04 = SyntheticRecoveryScenario(
        scenario_id="SRE-R04",
        name="HTTP 5xx error rate remains above SLO threshold",
        expected_status="NOT_RECOVERED",
        affected_services=["payment-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="payment-service", availability_ratio=0.88)],
            envelopes=r04_envs,
        ),
        window_config=fast_win,
        description="Persistent 11%-15% HTTP 5xx error rate blocks recovery.",
    )

    # SRE-R05: Partial recovery (downstream payment-service healthy, upstream checkout degraded)
    r05_envs = healthy_envs(
        "SRE-R05",
        "checkout-service",
        cpus=[92.0, 94.0, 91.0, 95.0],
        lats=[540.0, 560.0, 550.0, 580.0],
        errs=[0.08, 0.09, 0.07, 0.10],
    ) + healthy_envs(
        "SRE-R05",
        "payment-service",
        cpus=[25.0, 24.0, 23.0, 22.0],
        lats=[95.0, 92.0, 90.0, 88.0],
        errs=[0.001, 0.001, 0.0, 0.0],
    )
    sre_r05 = SyntheticRecoveryScenario(
        scenario_id="SRE-R05",
        name="Partial recovery across dependent services",
        expected_status="PARTIALLY_RECOVERED",
        affected_services=["checkout-service", "payment-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[
                ServiceHealthSnapshot(
                    service_name="checkout-service",
                    http_ok=True,
                    readiness_ok=False,
                    availability_ratio=0.91,
                ),
                ServiceHealthSnapshot(service_name="payment-service", availability_ratio=0.999),
            ],
            envelopes=r05_envs,
        ),
        window_config=fast_win,
        description="downstream payment-service recovered cleanly while upstream checkout-service remains degraded.",
    )

    # SRE-R06: Telemetry becomes unavailable during verification
    sre_r06 = SyntheticRecoveryScenario(
        scenario_id="SRE-R06",
        name="Telemetry unavailable during verification window",
        expected_status="INCONCLUSIVE",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            telemetry_healthy=False,
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.999)],
            envelopes=[],
        ),
        window_config=fast_win,
        description="Absence of telemetry/error logs during outage must produce INCONCLUSIVE.",
    )

    # SRE-R07: Recovery occurs temporarily and then regresses
    r07_envs = healthy_envs(
        "SRE-R07",
        "checkout-service",
        cpus=[32.0, 30.0, 28.0, 94.0],
        lats=[110.0, 105.0, 100.0, 620.0],
        errs=[0.001, 0.001, 0.001, 0.09],
    )
    sre_r07 = SyntheticRecoveryScenario(
        scenario_id="SRE-R07",
        name="Temporary recovery followed by symptom regression",
        expected_status="NOT_RECOVERED",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.97)],
            envelopes=r07_envs,
        ),
        window_config=fast_win,
        description="Metrics dipped healthy briefly before spiking back to 94% CPU / 620ms latency.",
    )

    # SRE-R08: Verification exceeds maximum configured duration (TIMED_OUT)
    sre_r08 = SyntheticRecoveryScenario(
        scenario_id="SRE-R08",
        name="Verification observation window timed out",
        expected_status="TIMED_OUT",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            elapsed_seconds=420.0,
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.995)],
            envelopes=r01_envs[:2],
        ),
        window_config=fast_win,
        description="Elapsed verification window exceeded 300s cap.",
    )

    # SRE-R09: Incompatible/incorrect baseline yields inconclusive evaluation
    sre_r09 = SyntheticRecoveryScenario(
        scenario_id="SRE-R09",
        name="Incompatible service baseline blocks false recovery claim",
        expected_status="INCONCLUSIVE",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.999)],
            envelopes=r01_envs,
        ),
        window_config=fast_win,
        create_invalid_baseline=True,
        baseline_service="unrelated-billing-svc",
        description="Baseline belongs to incompatible service; verifier stays INCONCLUSIVE.",
    )

    # SRE-R10: Recovery succeeds after delayed stabilization period
    t_delay = [t0 + timedelta(seconds=30 * i) for i in range(6)]
    r10_cpus = [88.0, 82.0, 38.0, 32.0, 29.0, 27.0]
    r10_lats = [490.0, 410.0, 150.0, 125.0, 115.0, 110.0]
    r10_errs = [0.05, 0.03, 0.002, 0.001, 0.001, 0.0]
    r10_envs: list[TelemetryEnvelope] = []
    for i, ts in enumerate(t_delay):
        r10_envs.append(_m_env("SRE-R10", i, ts, "checkout-service", "cpu_utilization", r10_cpus[i]))
        r10_envs.append(_m_env("SRE-R10", i, ts, "checkout-service", "api_latency_ms", r10_lats[i]))
        r10_envs.append(_m_env("SRE-R10", i, ts, "checkout-service", "http_5xx_rate", r10_errs[i]))
    sre_r10 = SyntheticRecoveryScenario(
        scenario_id="SRE-R10",
        name="Delayed stabilization followed by sustained healthy tail",
        expected_status="RECOVERED",
        affected_services=["checkout-service"],
        telemetry=RecoveryTelemetryBundle(
            service_health=[ServiceHealthSnapshot(service_name="checkout-service", availability_ratio=0.998)],
            envelopes=r10_envs,
        ),
        window_config=fast_win,
        expected_incident_resolved=True,
        description="Initial post-restart warm-up spike transitions cleanly into a 90s healthy tail.",
    )

    return [sre_r01, sre_r02, sre_r03, sre_r04, sre_r05, sre_r06, sre_r07, sre_r08, sre_r09, sre_r10]


def get_scenario_summary(s: SyntheticRecoveryScenario) -> dict[str, Any]:
    """Return compact metadata dictionary for reports without leaking execution state."""
    return {
        "scenario_id": s.scenario_id,
        "name": s.name,
        "expected_status": s.expected_status,
        "affected_services": s.affected_services,
        "expected_incident_resolved": s.expected_incident_resolved,
    }
