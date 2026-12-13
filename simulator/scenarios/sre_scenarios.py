"""Deterministic synthetic SRE fault scenarios (SRE-001..SRE-010) and normal operation."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from app.data.normalization.timestamps import build_deterministic_id
from app.data.schemas.log_event import CanonicalLogEvent, SeverityLevel
from app.data.schemas.metric_point import CanonicalMetricPoint
from app.data.schemas.trace import CanonicalTraceSpan
from app.telemetry.enrichment.enricher import DeterministicEventEnricher
from app.telemetry.schemas.envelope import TelemetryEnvelope


@dataclass(slots=True)
class SyntheticScenario:
    """Isolated telemetry scenario keeping ground truth strictly outside live inputs."""

    scenario_id: str
    name: str
    ground_truth_cause: str
    fault_start: datetime
    fault_end: datetime
    expected_services: list[str]
    expected_anomaly_types: list[str]
    expected_candidate_count: int
    envelopes: list[TelemetryEnvelope] = field(default_factory=list)
    event_labels: dict[str, int] = field(default_factory=dict)


def _metric_env(
    enricher: DeterministicEventEnricher,
    *,
    idx: int,
    ts: datetime,
    service: str,
    metric_name: str,
    value: float,
    unit: str = "%",
    resource_id: str | None = None,
    attrs: dict[str, object] | None = None,
    scenario_id: str,
) -> TelemetryEnvelope:
    mid = build_deterministic_id(scenario_id, "metric", service, metric_name, str(idx))
    rec = CanonicalMetricPoint(
        metric_id=mid,
        timestamp=ts,
        raw_timestamp=ts.isoformat(),
        source_dataset=f"synthetic:{scenario_id}",
        source_file="simulator",
        source_record_id=str(idx),
        metric_name=metric_name,
        metric_value=value,
        metric_type="gauge",
        unit=unit,
        service_name=service,
        host=f"{service}-pod-0",
        resource_id=resource_id or f"{service}-pod-0",
        attributes=attrs or {},
    )
    return enricher.enrich(
        rec,
        source_type="synthetic_simulator",
        source=f"synthetic:{scenario_id}",
        correlation_id=scenario_id,
    )


def _log_env(
    enricher: DeterministicEventEnricher,
    *,
    idx: int,
    ts: datetime,
    service: str,
    severity: SeverityLevel,
    message: str,
    trace_id: str | None = None,
    scenario_id: str,
) -> TelemetryEnvelope:
    eid = build_deterministic_id(scenario_id, "log", service, str(idx))
    rec = CanonicalLogEvent(
        event_id=eid,
        timestamp=ts,
        raw_timestamp=ts.isoformat(),
        source_timezone="UTC",
        source_dataset=f"synthetic:{scenario_id}",
        source_file="simulator",
        source_record_id=str(idx),
        service_name=service,
        host=f"{service}-pod-0",
        severity=severity,
        component=service,
        message=message,
        normalized_message=message,
        trace_id=trace_id,
    )
    return enricher.enrich(
        rec,
        source_type="synthetic_simulator",
        source=f"synthetic:{scenario_id}",
        correlation_id=scenario_id,
    )


def _trace_env(
    enricher: DeterministicEventEnricher,
    *,
    idx: int,
    ts: datetime,
    service: str,
    operation: str,
    duration_ms: float,
    status: str,
    trace_id: str,
    span_id: str,
    parent_span_id: str | None,
    scenario_id: str,
) -> TelemetryEnvelope:
    rec = CanonicalTraceSpan(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_span_id,
        timestamp=ts,
        raw_timestamp=ts.isoformat(),
        duration=duration_ms,
        duration_unit="ms",
        service_name=service,
        operation_name=operation,
        status=status,
        source_dataset=f"synthetic:{scenario_id}",
        source_file="simulator",
        source_record_id=str(idx),
    )
    return enricher.enrich(
        rec,
        source_type="synthetic_simulator",
        source=f"synthetic:{scenario_id}",
        correlation_id=scenario_id,
    )


def build_normal_operation_scenario(samples: int = 40) -> SyntheticScenario:
    """Healthy steady-state traffic across checkout, payment, and postgres-db (0 faults)."""
    enricher = DeterministicEventEnricher(environment="synthetic")
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    scen = SyntheticScenario(
        scenario_id="NORMAL-OP",
        name="Healthy Steady-State Operation",
        ground_truth_cause="none",
        fault_start=t0,
        fault_end=t0,
        expected_services=[],
        expected_anomaly_types=[],
        expected_candidate_count=0,
    )
    for i in range(samples):
        ts = t0 + timedelta(seconds=i * 10)
        for svc, cpu, mem, lat in (
            ("checkout-service", 24.0 + (i % 4), 45.0 + (i % 3), 42.0 + (i % 5)),
            ("payment-service", 20.0 + (i % 3), 42.0 + (i % 2), 35.0 + (i % 4)),
        ):
            e_cpu = _metric_env(
                enricher,
                idx=i * 10 + 1,
                ts=ts,
                service=svc,
                metric_name="cpu_utilization",
                value=cpu,
                scenario_id="NORMAL-OP",
            )
            e_mem = _metric_env(
                enricher,
                idx=i * 10 + 2,
                ts=ts,
                service=svc,
                metric_name="memory_utilization",
                value=mem,
                scenario_id="NORMAL-OP",
            )
            e_lat = _metric_env(
                enricher,
                idx=i * 10 + 3,
                ts=ts,
                service=svc,
                metric_name="api_latency_ms",
                value=lat,
                unit="ms",
                scenario_id="NORMAL-OP",
            )
            for env in (e_cpu, e_mem, e_lat):
                scen.envelopes.append(env)
                scen.event_labels[env.event_id] = 0
    return scen


def build_all_sre_scenarios() -> list[SyntheticScenario]:
    """Build deterministic scenarios SRE-001 through SRE-010."""
    enricher = DeterministicEventEnricher(environment="synthetic")
    base_ts = datetime(2026, 1, 1, 13, 0, 0, tzinfo=UTC)
    scenarios: list[SyntheticScenario] = []

    def _add_metric_scenario(
        sid: str,
        name: str,
        cause: str,
        service: str,
        metric_name: str,
        normal_val: float,
        fault_vals: list[float],
        expected_anom: str,
        *,
        unit: str = "%",
        attrs: dict[str, object] | None = None,
        recover_vals: list[float] | None = None,
    ) -> SyntheticScenario:
        t_start = base_ts + timedelta(minutes=len(scenarios) * 20)
        warm_n = 15
        f_start = t_start + timedelta(seconds=warm_n * 10)
        f_end = f_start + timedelta(seconds=(len(fault_vals) - 1) * 10)
        scen = SyntheticScenario(
            scenario_id=sid,
            name=name,
            ground_truth_cause=cause,
            fault_start=f_start,
            fault_end=f_end,
            expected_services=[service],
            expected_anomaly_types=[expected_anom],
            expected_candidate_count=1,
        )
        idx = 0
        for i in range(warm_n):
            ts = t_start + timedelta(seconds=i * 10)
            env = _metric_env(
                enricher,
                idx=idx,
                ts=ts,
                service=service,
                metric_name=metric_name,
                value=normal_val + (i % 2) * 0.2,
                unit=unit,
                attrs=attrs,
                scenario_id=sid,
            )
            scen.envelopes.append(env)
            scen.event_labels[env.event_id] = 0
            idx += 1
        for j, fval in enumerate(fault_vals):
            ts = f_start + timedelta(seconds=j * 10)
            env = _metric_env(
                enricher,
                idx=idx,
                ts=ts,
                service=service,
                metric_name=metric_name,
                value=fval,
                unit=unit,
                attrs=attrs,
                scenario_id=sid,
            )
            scen.envelopes.append(env)
            scen.event_labels[env.event_id] = 1
            idx += 1
        if recover_vals:
            for k, rval in enumerate(recover_vals):
                ts = f_end + timedelta(seconds=(k + 1) * 10)
                env = _metric_env(
                    enricher,
                    idx=idx,
                    ts=ts,
                    service=service,
                    metric_name=metric_name,
                    value=rval,
                    unit=unit,
                    attrs=attrs,
                    scenario_id=sid,
                )
                scen.envelopes.append(env)
                scen.event_labels[env.event_id] = 0
                idx += 1
        scenarios.append(scen)
        return scen

    _add_metric_scenario(
        "SRE-001",
        "CPU Spike",
        "checkout-service CPU loop",
        "checkout-service",
        "cpu_utilization",
        25.0,
        [92.0, 96.5, 97.2, 95.8, 94.0],
        "cpu_saturation",
    )
    _add_metric_scenario(
        "SRE-002",
        "Memory Pressure",
        "payment-service memory leak",
        "payment-service",
        "memory_utilization",
        48.0,
        [79.0, 84.0, 88.5, 93.0, 96.5],
        "memory_pressure",
    )
    _add_metric_scenario(
        "SRE-003",
        "Database Connection Exhaustion",
        "postgres-db pool exhausted",
        "postgres-db",
        "db_pool_utilization",
        0.35,
        [0.89, 0.96, 0.99, 1.0, 1.0],
        "db_connection_saturation",
        unit="ratio",
    )
    _add_metric_scenario(
        "SRE-004",
        "API Latency Increase",
        "checkout-service tail latency",
        "checkout-service",
        "p95_latency_ms",
        45.0,
        [480.0, 950.0, 1320.0, 1450.0],
        "api_latency_high",
        unit="ms",
    )
    _add_metric_scenario(
        "SRE-005",
        "HTTP 500 Increase",
        "checkout-service 5xx burst",
        "checkout-service",
        "http_5xx_rate",
        0.004,
        [0.12, 0.28, 0.35, 0.40],
        "http_error_rate_high",
        unit="ratio",
        attrs={"request_count": 120},
    )
    _add_metric_scenario(
        "SRE-006",
        "Service Unavailable",
        "payment-service health check failed",
        "payment-service",
        "health_check_status",
        1.0,
        [0.0, 0.0, 0.0, 0.0],
        "service_unavailable",
        unit="bool",
    )
    _add_metric_scenario(
        "SRE-007",
        "Disk Pressure",
        "postgres-db WAL volume near full",
        "postgres-db",
        "disk_utilization",
        52.0,
        [86.0, 90.0, 94.0, 97.0],
        "disk_pressure",
    )

    # SRE-008: Network latency via distributed trace spans
    t8 = base_ts + timedelta(minutes=len(scenarios) * 20)
    f8_start = t8 + timedelta(seconds=150)
    s8 = SyntheticScenario(
        scenario_id="SRE-008",
        name="Network Latency Increase",
        ground_truth_cause="payment-service network delay",
        fault_start=f8_start,
        fault_end=f8_start + timedelta(seconds=30),
        expected_services=["payment-service"],
        expected_anomaly_types=["trace_slow_span"],
        expected_candidate_count=1,
    )
    for i in range(15):
        env = _trace_env(
            enricher,
            idx=i,
            ts=t8 + timedelta(seconds=i * 10),
            service="payment-service",
            operation="POST /payments/charge",
            duration_ms=22.0 + (i % 3),
            status="0",
            trace_id=f"08{i:030x}",
            span_id=f"08{i:014x}",
            parent_span_id=None,
            scenario_id="SRE-008",
        )
        s8.envelopes.append(env)
        s8.event_labels[env.event_id] = 0
    for j in range(4):
        env = _trace_env(
            enricher,
            idx=20 + j,
            ts=f8_start + timedelta(seconds=j * 10),
            service="payment-service",
            operation="POST /payments/charge",
            duration_ms=920.0 + j * 80.0,
            status="0",
            trace_id=f"08f{j:029x}",
            span_id=f"08f{j:013x}",
            parent_span_id=None,
            scenario_id="SRE-008",
        )
        s8.envelopes.append(env)
        s8.event_labels[env.event_id] = 1
    scenarios.append(s8)

    # SRE-009: Cascading failure across postgres-db -> payment-service -> checkout-service
    t9 = base_ts + timedelta(minutes=len(scenarios) * 20)
    f9_start = t9 + timedelta(seconds=150)
    s9 = SyntheticScenario(
        scenario_id="SRE-009",
        name="Cascading Service Failure",
        ground_truth_cause="postgres-db saturation propagating to payment and checkout",
        fault_start=f9_start,
        fault_end=f9_start + timedelta(seconds=40),
        expected_services=["postgres-db", "payment-service", "checkout-service"],
        expected_anomaly_types=["db_connection_saturation", "trace_failed_span", "http_error_rate_high"],
        expected_candidate_count=1,
    )
    for i in range(15):
        env = _metric_env(
            enricher,
            idx=i,
            ts=t9 + timedelta(seconds=i * 10),
            service="postgres-db",
            metric_name="db_pool_utilization",
            value=0.35,
            unit="ratio",
            scenario_id="SRE-009",
        )
        s9.envelopes.append(env)
        s9.event_labels[env.event_id] = 0
    cascade_trace = "09" + ("a" * 30)
    cascade_events = [
        _metric_env(
            enricher,
            idx=100,
            ts=f9_start,
            service="postgres-db",
            metric_name="db_pool_utilization",
            value=0.99,
            unit="ratio",
            scenario_id="SRE-009",
        ),
        _metric_env(
            enricher,
            idx=101,
            ts=f9_start + timedelta(seconds=5),
            service="postgres-db",
            metric_name="db_pool_utilization",
            value=1.0,
            unit="ratio",
            scenario_id="SRE-009",
        ),
        _trace_env(
            enricher,
            idx=102,
            ts=f9_start + timedelta(seconds=10),
            service="payment-service",
            operation="POST /payments/charge",
            duration_ms=1450.0,
            status="500",
            trace_id=cascade_trace,
            span_id="2222222222222222",
            parent_span_id="1111111111111111",
            scenario_id="SRE-009",
        ),
        _trace_env(
            enricher,
            idx=103,
            ts=f9_start + timedelta(seconds=12),
            service="checkout-service",
            operation="POST /checkout",
            duration_ms=1520.0,
            status="502",
            trace_id=cascade_trace,
            span_id="1111111111111111",
            parent_span_id=None,
            scenario_id="SRE-009",
        ),
        _log_env(
            enricher,
            idx=104,
            ts=f9_start + timedelta(seconds=15),
            service="checkout-service",
            severity="ERROR",
            message="Checkout failed: upstream payment timeout",
            trace_id=cascade_trace,
            scenario_id="SRE-009",
        ),
        _metric_env(
            enricher,
            idx=105,
            ts=f9_start + timedelta(seconds=20),
            service="checkout-service",
            metric_name="http_5xx_rate",
            value=0.35,
            unit="ratio",
            attrs={"request_count": 100},
            scenario_id="SRE-009",
        ),
        _metric_env(
            enricher,
            idx=106,
            ts=f9_start + timedelta(seconds=25),
            service="checkout-service",
            metric_name="http_5xx_rate",
            value=0.40,
            unit="ratio",
            attrs={"request_count": 100},
            scenario_id="SRE-009",
        ),
    ]
    for env in cascade_events:
        s9.envelopes.append(env)
        s9.event_labels[env.event_id] = 1
    scenarios.append(s9)

    # SRE-010: Recovery after a fault
    _add_metric_scenario(
        "SRE-010",
        "Recovery After CPU Fault",
        "transient CPU spike followed by clean recovery",
        "checkout-service",
        "cpu_utilization",
        25.0,
        [93.0, 96.0, 97.0],
        "cpu_saturation",
        recover_vals=[26.0, 25.5, 24.8, 25.1, 24.9, 25.0],
    )

    return scenarios
