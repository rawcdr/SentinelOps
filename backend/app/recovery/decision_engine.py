"""Deterministic Recovery Decision Engine (zero LLM involvement)."""

from dataclasses import dataclass, field

from app.recovery.checkers import CheckerSuiteOutput
from app.recovery.schemas import RecoveryStatus, RecoveryTelemetryBundle, VerificationWindowConfig


@dataclass(slots=True)
class DecisionOutcome:
    """Deterministic recovery evaluation verdict."""

    status: RecoveryStatus
    reason: str
    evidence_ids: list[str] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)


class RecoveryDecisionEngine:
    """Evaluates multi-signal verification evidence strictly via deterministic rules."""

    def decide(
        self,
        *,
        affected_services: list[str],
        bundle: RecoveryTelemetryBundle | None,
        suite: CheckerSuiteOutput | None,
        window_cfg: VerificationWindowConfig,
        baseline_valid: bool | None = None,
        baseline_reason: str | None = None,
    ) -> DecisionOutcome:
        if bundle is None:
            return DecisionOutcome(
                status="INCONCLUSIVE",
                reason="No post-remediation telemetry bundle was provided for verification.",
                metadata={"missing_telemetry": True},
            )

        if bundle.simulate_infra_error:
            return DecisionOutcome(
                status="VERIFICATION_FAILED",
                reason=f"Verification infrastructure failure: {bundle.simulate_infra_error}",
                metadata={"infra_error": bundle.simulate_infra_error},
            )

        if bundle.elapsed_seconds is not None and bundle.elapsed_seconds > window_cfg.max_duration_seconds:
            return DecisionOutcome(
                status="TIMED_OUT",
                reason=(
                    f"Recovery verification exceeded configured max duration "
                    f"({bundle.elapsed_seconds}s > {window_cfg.max_duration_seconds}s)."
                ),
                evidence_ids=suite.evidence_ids if suite else [],
                metadata={"elapsed_seconds": bundle.elapsed_seconds, "max_duration": window_cfg.max_duration_seconds},
            )

        if not bundle.telemetry_healthy:
            return DecisionOutcome(
                status="INCONCLUSIVE",
                reason="Telemetry ingestion/collection reported unhealthy; missing signals never imply recovery.",
                evidence_ids=suite.evidence_ids if suite else [],
                metadata={"telemetry_healthy": False},
            )

        if baseline_valid is False:
            return DecisionOutcome(
                status="INCONCLUSIVE",
                reason=f"Attached pre-remediation baseline cannot support comparison ({baseline_reason}).",
                evidence_ids=suite.evidence_ids if suite else [],
                metadata={"baseline_reason": baseline_reason or "invalid_baseline"},
            )

        assert suite is not None
        if suite.regression_detected:
            return DecisionOutcome(
                status="NOT_RECOVERED",
                reason="Temporary recovery regressed back above threshold before observation window closed.",
                evidence_ids=suite.evidence_ids,
                metadata={"regression_detected": True},
            )

        # Evaluate per-service recovery across affected services
        per_svc_recovered: dict[str, bool] = {}
        any_failed = False
        any_recovered = False
        any_insufficient = False

        for svc in affected_services:
            h_ok = suite.service_health_ok.get(svc, False) if window_cfg.require_health else True
            m_ok = suite.service_metrics_ok.get(svc) if window_cfg.require_metrics else True
            if (window_cfg.require_health and not h_ok) or m_ok is False:
                per_svc_recovered[svc] = False
                any_failed = True
            elif m_ok is None:
                per_svc_recovered[svc] = False
                any_insufficient = True
            else:
                per_svc_recovered[svc] = True
                any_recovered = True

        # Cross-cutting log, trace, SLO checks
        if suite.logs_ok is False or suite.traces_ok is False or suite.slo_ok is False:
            any_failed = True
        if suite.logs_ok is None or suite.traces_ok is None or (window_cfg.require_slo and suite.slo_ok is None):
            any_insufficient = True

        # Partial recovery when at least one affected service recovered while another failed or degraded
        if any_recovered and any_failed:
            failed_svcs = [s for s, ok in per_svc_recovered.items() if not ok]
            return DecisionOutcome(
                status="PARTIALLY_RECOVERED",
                reason=(
                    f"Partial recovery across services: recovered={[s for s, ok in per_svc_recovered.items() if ok]}, "
                    f"unhealthy={failed_svcs}, slo={suite.slo_ok}, logs={suite.logs_ok}, traces={suite.traces_ok}."
                ),
                evidence_ids=suite.evidence_ids,
                metadata={
                    "per_service": per_svc_recovered,
                    "slo_ok": suite.slo_ok,
                    "logs_ok": suite.logs_ok,
                    "traces_ok": suite.traces_ok,
                },
            )

        if any_failed:
            return DecisionOutcome(
                status="NOT_RECOVERED",
                reason=(
                    f"Post-remediation checks failed: health={suite.service_health_ok}, "
                    f"metrics={suite.service_metrics_ok}, slo_ok={suite.slo_ok}, "
                    f"logs_ok={suite.logs_ok}, traces_ok={suite.traces_ok}."
                ),
                evidence_ids=suite.evidence_ids,
                metadata={
                    "per_service": per_svc_recovered,
                    "slo_ok": suite.slo_ok,
                    "logs_ok": suite.logs_ok,
                    "traces_ok": suite.traces_ok,
                },
            )

        if any_insufficient or suite.insufficient_data_reasons:
            return DecisionOutcome(
                status="INCONCLUSIVE",
                reason=(
                    "Insufficient post-remediation evidence for recovery verdict: "
                    + ("; ".join(suite.insufficient_data_reasons[:5]) or f"slo_ok={suite.slo_ok}")
                ),
                evidence_ids=suite.evidence_ids,
                metadata={
                    "insufficient_reasons": suite.insufficient_data_reasons,
                    "per_service": per_svc_recovered,
                },
            )

        return DecisionOutcome(
            status="RECOVERED",
            reason=(
                f"All independent health, metric, SLO, log, and trace checks satisfied sustained recovery "
                f"criteria for services {affected_services}."
            ),
            evidence_ids=suite.evidence_ids,
            metadata={
                "per_service": per_svc_recovered,
                "slo_ok": suite.slo_ok,
                "logs_ok": suite.logs_ok,
                "traces_ok": suite.traces_ok,
            },
        )
