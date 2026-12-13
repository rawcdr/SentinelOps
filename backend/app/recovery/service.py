"""High-level Phase 07 Independent Recovery Verification Service."""

import time
import uuid
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from prometheus_client import Counter, Histogram
from sqlalchemy import Select, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config.settings import Settings
from app.database.base import Base
from app.database.session import transaction_scope
from app.incidents.incident_service import IncidentService
from app.incidents.lifecycle import InvalidTransitionError
from app.incidents.models import IncidentEventRecord
from app.incidents.repository import IncidentRepository
from app.incidents.schemas.incident import IncidentEventSchema, TransitionRequest
from app.incidents.service_registry import ServiceRegistryService
from app.recovery.baseline import BaselineManager
from app.recovery.checkers import CheckerSuiteOutput, run_independent_checkers
from app.recovery.decision_engine import DecisionOutcome, RecoveryDecisionEngine
from app.recovery.models import (
    RecoveryBaselineRecord,
    RecoveryDecisionRecord,
    RecoveryObservationRecord,
    RecoveryVerificationRecord,
)
from app.recovery.publisher import RecoveryEventPublisher
from app.recovery.schemas import (
    BaselineCaptureInput,
    CancelVerificationInput,
    IncidentRecoveryStatus,
    PaginatedVerificationsResponse,
    RecoveryBaselineSchema,
    RecoveryDecisionSchema,
    RecoveryObservationSchema,
    RecoveryStatistics,
    RecoveryTelemetryBundle,
    RecoveryVerificationCreate,
    RecoveryVerificationDetail,
    RecoveryVerificationSchema,
    RetryVerificationInput,
    ServiceHealthReport,
    SLOPolicyConfig,
    VerificationWindowConfig,
)
from app.remediation.models import RemediationExecutionRecord, RemediationPlanRecord
from app.remediation.schemas import validate_human_actor

RECOVERY_VERIFICATIONS_TOTAL = Counter(
    "sentinelops_recovery_verifications_total",
    "Total recovery verifications by final status.",
    ["status"],
)
RECOVERY_DURATION_SECONDS = Histogram(
    "sentinelops_recovery_verification_seconds",
    "Execution duration of independent recovery verification runs.",
)


class RecoveryNotFoundError(LookupError):
    """Raised when a recovery verification record cannot be located."""


class InvalidExecutionReferenceError(LookupError):
    """Raised when a referenced remediation execution record does not exist or mismatches incident."""


class InvalidRecoveryStateError(ValueError):
    """Raised when a recovery lifecycle operation is disallowed in its current status."""


@dataclass(slots=True)
class RecoveryCounters:
    """In-process Phase 07 recovery counters."""

    verifications_run: int = 0
    recovered_count: int = 0
    partially_recovered_count: int = 0
    not_recovered_count: int = 0
    inconclusive_count: int = 0
    failed_or_timed_out_count: int = 0
    incidents_auto_resolved: int = 0
    regressions_detected: int = 0
    idempotent_hits: int = 0


class RecoveryVerificationService:
    """Orchestrates baseline capture, multi-source independent checks, deterministic decisions & lifecycle sync."""

    def __init__(
        self,
        settings: Settings,
        *,
        incident_service: IncidentService,
        publisher: RecoveryEventPublisher | None = None,
    ) -> None:
        self.settings = settings
        self.incident_service = incident_service
        self.publisher = publisher or RecoveryEventPublisher(stream_name=settings.nats_recovery_stream_name)
        self.baseline_manager = BaselineManager()
        self.decision_engine = RecoveryDecisionEngine()
        self._incident_repo = IncidentRepository()
        self._service_registry = ServiceRegistryService()
        self.stats = RecoveryCounters()

    def ensure_schema(self) -> None:
        """Create schema in SQLite test environments cleanly."""
        if str(self.incident_service.engine.url).startswith("sqlite"):
            Base.metadata.create_all(self.incident_service.engine)

    def default_slo_policy(self) -> SLOPolicyConfig:
        return SLOPolicyConfig(
            availability_target=self.settings.recovery_slo_availability_target,
            p95_latency_ms=self.settings.recovery_slo_p95_latency_ms,
            error_rate_target=self.settings.recovery_slo_error_rate_target,
            min_samples=self.settings.recovery_default_min_samples,
        )

    def default_window_config(self) -> VerificationWindowConfig:
        return VerificationWindowConfig(
            min_samples=self.settings.recovery_default_min_samples,
            min_sustained_seconds=self.settings.recovery_default_sustained_seconds,
            max_duration_seconds=self.settings.recovery_default_max_duration_seconds,
            poll_interval_seconds=self.settings.recovery_default_poll_interval_seconds,
        )

    def capture_baseline(self, inp: BaselineCaptureInput) -> RecoveryBaselineSchema:
        """Capture and persist a pre-remediation baseline snapshot cleanly."""
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            self._incident_repo.get_incident(session, inp.incident_id)
            rec = self.baseline_manager.capture_baseline(
                session,
                inp,
                min_samples=self.settings.recovery_default_min_samples,
            )
            return RecoveryBaselineSchema.model_validate(rec)

    def _build_dependency_map(self, session: Session, services: list[str]) -> dict[str, list[str]]:
        dep_map: dict[str, list[str]] = {}
        for svc in services:
            try:
                resolved = self._service_registry.get_dependencies(session, svc)
                dep_map[svc] = [d.target_service_name for d in resolved.downstream]
            except Exception:
                dep_map[svc] = []
        return dep_map

    def _evaluate_bundle(
        self,
        session: Session,
        *,
        affected_services: list[str],
        bundle: RecoveryTelemetryBundle | None,
        window_cfg: VerificationWindowConfig,
        slo_cfg: SLOPolicyConfig,
        expected_conditions: dict[str, Any],
        baseline_id: str | None,
    ) -> tuple[CheckerSuiteOutput | None, DecisionOutcome]:
        dep_map = self._build_dependency_map(session, affected_services)
        db_ok = self.incident_service.is_database_reachable()

        baseline: RecoveryBaselineRecord | None = None
        baseline_valid: bool | None = None
        baseline_reason: str | None = None
        if baseline_id is not None:
            baseline = session.get(RecoveryBaselineRecord, baseline_id)
            env_name = bundle.environment if bundle else self.settings.app_env
            baseline_valid, baseline_reason = self.baseline_manager.validate_compatibility(
                baseline,
                expected_services=affected_services,
                expected_environment=env_name,
                min_samples=window_cfg.min_samples,
            )

        if bundle is None or bundle.simulate_infra_error or not bundle.telemetry_healthy or baseline_valid is False:
            outcome = self.decision_engine.decide(
                affected_services=affected_services,
                bundle=bundle,
                suite=None,
                window_cfg=window_cfg,
                baseline_valid=baseline_valid,
                baseline_reason=baseline_reason,
            )
            return None, outcome

        if bundle.elapsed_seconds is not None and bundle.elapsed_seconds > window_cfg.max_duration_seconds:
            outcome = self.decision_engine.decide(
                affected_services=affected_services,
                bundle=bundle,
                suite=None,
                window_cfg=window_cfg,
                baseline_valid=baseline_valid,
                baseline_reason=baseline_reason,
            )
            return None, outcome

        try:
            suite = run_independent_checkers(
                affected_services=affected_services,
                bundle=bundle,
                dependency_map=dep_map,
                db_reachable=db_ok,
                window_cfg=window_cfg,
                slo_cfg=slo_cfg,
                expected_conditions=expected_conditions,
                baseline=baseline,
            )
            outcome = self.decision_engine.decide(
                affected_services=affected_services,
                bundle=bundle,
                suite=suite,
                window_cfg=window_cfg,
                baseline_valid=baseline_valid,
                baseline_reason=baseline_reason,
            )
            return suite, outcome
        except Exception as exc:
            return (
                None,
                DecisionOutcome(
                    status="VERIFICATION_FAILED",
                    reason=f"Independent verification pipeline failed cleanly: {exc}",
                    metadata={"exception": str(exc)},
                ),
            )

    def _record_counters_and_metrics(
        self,
        outcome: DecisionOutcome,
        suite: CheckerSuiteOutput | None,
        dur_s: float,
    ) -> None:
        self.stats.verifications_run += 1
        RECOVERY_VERIFICATIONS_TOTAL.labels(status=outcome.status).inc()
        RECOVERY_DURATION_SECONDS.observe(dur_s)
        if suite and suite.regression_detected:
            self.stats.regressions_detected += 1
        if outcome.status == "RECOVERED":
            self.stats.recovered_count += 1
        elif outcome.status == "PARTIALLY_RECOVERED":
            self.stats.partially_recovered_count += 1
        elif outcome.status == "NOT_RECOVERED":
            self.stats.not_recovered_count += 1
        elif outcome.status == "INCONCLUSIVE":
            self.stats.inconclusive_count += 1
        elif outcome.status in {"VERIFICATION_FAILED", "TIMED_OUT"}:
            self.stats.failed_or_timed_out_count += 1

    def _sync_incident_lifecycle(
        self,
        *,
        incident_id: str,
        verification_id: str,
        outcome: DecisionOutcome,
        actor: str,
        auto_resolve: bool,
    ) -> None:
        """Append recovery decision timeline entry and resolve ONLY via Phase 04 lifecycle rules."""
        with transaction_scope(self.incident_service.session_factory) as session:
            inc = self._incident_repo.get_incident(session, incident_id)
            self._incident_repo.append_event(
                session,
                incident_id=inc.id,
                event_type="RECOVERY_VERIFICATION_RECORDED",
                previous_value=inc.status,
                new_value=outcome.status,
                actor=actor,
                reason=outcome.reason,
                timestamp=datetime.now(UTC),
                metadata={
                    "verification_id": verification_id,
                    "recovery_status": outcome.status,
                    "evidence_ids": outcome.evidence_ids[:50],
                },
            )
            session.flush()

        # Only RECOVERED may transition incident to RESOLVED via validated Phase 04 state machine.
        if outcome.status == "RECOVERED" and auto_resolve:
            try:
                self.incident_service.transition_incident(
                    incident_id,
                    target_status="RESOLVED",
                    req=TransitionRequest(
                        actor=actor,
                        reason=f"Resolved after independent recovery verification {verification_id}: {outcome.reason}",
                        metadata={"verification_id": verification_id, "recovery_status": outcome.status},
                    ),
                )
                self.stats.incidents_auto_resolved += 1
            except InvalidTransitionError:
                # Preserve lifecycle validity cleanly if incident was already RESOLVED or CLOSED
                pass

    def verify_recovery(self, req: RecoveryVerificationCreate) -> RecoveryVerificationDetail:
        """Run deterministic independent recovery verification without trusting execution state alone."""
        self.ensure_schema()
        t0 = time.perf_counter()
        creator = validate_human_actor(req.created_by or "recovery-verifier", "created_by")
        idem_key = req.idempotency_key or (
            f"exec-verify-{req.execution_id}" if req.execution_id else f"verif-{uuid.uuid4().hex[:12]}"
        )

        # 1. Idempotency + link validation inside atomic read transaction
        with transaction_scope(self.incident_service.session_factory) as session:
            existing = session.scalar(
                select(RecoveryVerificationRecord).where(RecoveryVerificationRecord.idempotency_key == idem_key)
            )
            if existing is not None:
                self.stats.idempotent_hits += 1
                return RecoveryVerificationDetail.model_validate(existing)

            inc = self._incident_repo.get_incident(session, req.incident_id)
            remediation_id = req.remediation_id
            expected_conditions = dict(req.expected_recovery_conditions)
            inferred_services = list(req.affected_services)

            if req.execution_id:
                exec_rec = session.get(RemediationExecutionRecord, req.execution_id)
                if exec_rec is None:
                    raise InvalidExecutionReferenceError(f"Execution '{req.execution_id}' not found")
                if remediation_id and exec_rec.remediation_id != remediation_id:
                    raise InvalidExecutionReferenceError(
                        f"Execution '{req.execution_id}' does not belong to remediation '{remediation_id}'"
                    )
                remediation_id = exec_rec.remediation_id
                plan_rec = session.get(RemediationPlanRecord, remediation_id)
                if plan_rec is not None:
                    if plan_rec.incident_id != inc.id:
                        raise InvalidExecutionReferenceError(
                            f"Execution '{req.execution_id}' belongs to incident '{plan_rec.incident_id}', "
                            f"not '{inc.id}'"
                        )
                    if not inferred_services:
                        inferred_services = [plan_rec.target_service]
                    if not expected_conditions and plan_rec.expected_outcome:
                        expected_conditions = dict(plan_rec.expected_outcome)
            elif remediation_id:
                plan_rec = session.get(RemediationPlanRecord, remediation_id)
                if plan_rec is None:
                    raise InvalidExecutionReferenceError(f"Remediation plan '{remediation_id}' not found")
                if not inferred_services:
                    inferred_services = [plan_rec.target_service]

            if not inferred_services:
                inferred_services = list(inc.affected_services or [inc.primary_service])

            # Run deterministic independent checkers + decision engine
            suite, outcome = self._evaluate_bundle(
                session,
                affected_services=inferred_services,
                bundle=req.telemetry,
                window_cfg=req.window_config,
                slo_cfg=req.slo_config,
                expected_conditions=expected_conditions,
                baseline_id=req.baseline_id,
            )

            now = datetime.now(UTC)
            verif = RecoveryVerificationRecord(
                idempotency_key=idem_key,
                incident_id=inc.id,
                remediation_id=remediation_id,
                execution_id=req.execution_id,
                baseline_id=req.baseline_id,
                affected_services=inferred_services,
                status=outcome.status,
                decision_reason=outcome.reason,
                verification_window=req.window_config.model_dump(mode="json"),
                created_by=creator,
                started_at=now,
                completed_at=now,
                metadata_json={**dict(req.metadata), **outcome.metadata},
            )
            session.add(verif)
            session.flush()

            if suite is not None:
                for obs in suite.observations:
                    session.add(
                        RecoveryObservationRecord(
                            verification_id=verif.id,
                            source_type=obs.source_type,
                            service_name=obs.service_name,
                            metric_name=obs.metric_name,
                            observed_value=obs.observed_value,
                            expected_value=obs.expected_value,
                            threshold=obs.threshold,
                            passed=obs.passed,
                            status=obs.status,
                            timestamp=obs.timestamp,
                            source_reference=obs.source_reference,
                            details_json=obs.details,
                        )
                    )

            session.add(
                RecoveryDecisionRecord(
                    verification_id=verif.id,
                    status=outcome.status,
                    decision_reason=outcome.reason,
                    evidence_ids=list(outcome.evidence_ids),
                    evaluated_at=now,
                    metadata_json={
                        "actor": creator,
                        "remediation_id": remediation_id,
                        "execution_id": req.execution_id,
                        **outcome.metadata,
                    },
                )
            )
            session.flush()
            verif_id = verif.id
            inc_id = inc.id
            detail = RecoveryVerificationDetail.model_validate(verif)

        dur_s = max(0.0, time.perf_counter() - t0)
        self._record_counters_and_metrics(outcome, suite, dur_s)

        # Isolate lifecycle timeline sync and event publishing safely
        with suppress(Exception):
            self._sync_incident_lifecycle(
                incident_id=inc_id,
                verification_id=verif_id,
                outcome=outcome,
                actor=creator,
                auto_resolve=req.window_config.auto_resolve_incident,
            )

        return detail

    def retry_verification(self, verification_id: str, req: RetryVerificationInput) -> RecoveryVerificationDetail:
        """Append a fresh verification pass over updated telemetry without mutating earlier decision rows."""
        self.ensure_schema()
        actor = validate_human_actor(req.actor or "recovery-verifier", "actor")
        t0 = time.perf_counter()

        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            if verif.status == "CANCELLED":
                raise InvalidRecoveryStateError("Cannot retry a CANCELLED verification")

            win_cfg = VerificationWindowConfig.model_validate(verif.verification_window or {})
            slo_cfg = self.default_slo_policy()
            suite, outcome = self._evaluate_bundle(
                session,
                affected_services=list(verif.affected_services or []),
                bundle=req.telemetry,
                window_cfg=win_cfg,
                slo_cfg=slo_cfg,
                expected_conditions={},
                baseline_id=verif.baseline_id,
            )
            now = datetime.now(UTC)
            verif.status = outcome.status
            verif.decision_reason = outcome.reason
            verif.completed_at = now

            if suite is not None:
                for obs in suite.observations:
                    session.add(
                        RecoveryObservationRecord(
                            verification_id=verif.id,
                            source_type=obs.source_type,
                            service_name=obs.service_name,
                            metric_name=obs.metric_name,
                            observed_value=obs.observed_value,
                            expected_value=obs.expected_value,
                            threshold=obs.threshold,
                            passed=obs.passed,
                            status=obs.status,
                            timestamp=obs.timestamp,
                            source_reference=obs.source_reference,
                            details_json=obs.details,
                        )
                    )

            session.add(
                RecoveryDecisionRecord(
                    verification_id=verif.id,
                    status=outcome.status,
                    decision_reason=f"Retry ({req.reason}): {outcome.reason}",
                    evidence_ids=list(outcome.evidence_ids),
                    evaluated_at=now,
                    metadata_json={"actor": actor, "retry": True, **dict(req.metadata), **outcome.metadata},
                )
            )
            session.flush()
            inc_id = verif.incident_id
            detail = RecoveryVerificationDetail.model_validate(verif)

        self._record_counters_and_metrics(outcome, suite, max(0.0, time.perf_counter() - t0))
        with suppress(Exception):
            self._sync_incident_lifecycle(
                incident_id=inc_id,
                verification_id=verification_id,
                outcome=outcome,
                actor=actor,
                auto_resolve=win_cfg.auto_resolve_incident,
            )
        return detail

    def cancel_verification(self, verification_id: str, req: CancelVerificationInput) -> RecoveryVerificationSchema:
        """Cancel a recovery verification and record an append-only cancellation decision."""
        self.ensure_schema()
        actor = validate_human_actor(req.actor or "recovery-operator", "actor")
        now = datetime.now(UTC)
        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            if verif.status in {"RECOVERED", "CANCELLED"}:
                raise InvalidRecoveryStateError(f"Cannot cancel verification in status '{verif.status}'")
            verif.status = "CANCELLED"
            verif.decision_reason = f"Cancelled by {actor}: {req.reason}"
            verif.completed_at = now
            session.add(
                RecoveryDecisionRecord(
                    verification_id=verif.id,
                    status="CANCELLED",
                    decision_reason=verif.decision_reason,
                    evidence_ids=[],
                    evaluated_at=now,
                    metadata_json={"actor": actor, **dict(req.metadata)},
                )
            )
            session.flush()
            return RecoveryVerificationSchema.model_validate(verif)

    def list_verifications(
        self,
        *,
        incident_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedVerificationsResponse:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            stmt: Select[tuple[RecoveryVerificationRecord]] = select(RecoveryVerificationRecord)
            if incident_id:
                stmt = stmt.where(RecoveryVerificationRecord.incident_id == incident_id)
            if status:
                stmt = stmt.where(RecoveryVerificationRecord.status == status)
            rows = list(session.scalars(stmt.order_by(RecoveryVerificationRecord.started_at.desc())).all())
            sliced = rows[offset : offset + limit]
            return PaginatedVerificationsResponse(
                total=len(rows),
                count=len(sliced),
                verifications=[RecoveryVerificationSchema.model_validate(r) for r in sliced],
            )

    def get_verification_detail(self, verification_id: str) -> RecoveryVerificationDetail:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            return RecoveryVerificationDetail.model_validate(verif)

    def get_observations(self, verification_id: str) -> list[RecoveryObservationSchema]:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            return [RecoveryObservationSchema.model_validate(o) for o in verif.observations]

    def get_decisions(self, verification_id: str) -> list[RecoveryDecisionSchema]:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            return [RecoveryDecisionSchema.model_validate(d) for d in verif.decisions]

    def get_incident_timeline(self, verification_id: str) -> list[IncidentEventSchema]:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            verif = session.get(RecoveryVerificationRecord, verification_id)
            if verif is None:
                raise RecoveryNotFoundError(f"Recovery verification '{verification_id}' not found")
            rows = list(
                session.scalars(
                    select(IncidentEventRecord)
                    .where(IncidentEventRecord.incident_id == verif.incident_id)
                    .order_by(IncidentEventRecord.timestamp.asc())
                ).all()
            )
            return [IncidentEventSchema.model_validate(r) for r in rows]

    def get_incident_recovery_status(self, incident_id: str) -> IncidentRecoveryStatus:
        self.ensure_schema()
        with transaction_scope(self.incident_service.session_factory) as session:
            inc = self._incident_repo.get_incident(session, incident_id)
            latest = session.scalar(
                select(RecoveryVerificationRecord)
                .where(RecoveryVerificationRecord.incident_id == inc.id)
                .order_by(RecoveryVerificationRecord.started_at.desc())
            )
            return IncidentRecoveryStatus(
                incident_id=inc.id,
                incident_status=inc.status,
                latest_verification=RecoveryVerificationSchema.model_validate(latest) if latest else None,
            )

    def get_service_health(self, service_name: str) -> ServiceHealthReport:
        self.ensure_schema()
        db_ok = self.incident_service.is_database_reachable()
        with transaction_scope(self.incident_service.session_factory) as session:
            try:
                deps = self._service_registry.get_dependencies(session, service_name)
                downstream = [d.target_service_name for d in deps.downstream]
                upstream = [u.source_service_name for u in deps.upstream]
            except Exception:
                downstream, upstream = [], []
            obs_rows = list(
                session.scalars(
                    select(RecoveryObservationRecord)
                    .where(RecoveryObservationRecord.service_name == service_name)
                    .order_by(RecoveryObservationRecord.timestamp.desc())
                    .limit(10)
                ).all()
            )
            obs_schemas = [RecoveryObservationSchema.model_validate(o) for o in obs_rows]
            inferred = "UNKNOWN"
            if obs_schemas:
                if any(o.passed is False for o in obs_schemas[:3]):
                    inferred = "DEGRADED"
                elif all(o.passed is True for o in obs_schemas[:3]):
                    inferred = "HEALTHY"
            return ServiceHealthReport(
                service_name=service_name,
                database_reachable=db_ok,
                downstream_dependencies=downstream,
                upstream_dependents=upstream,
                latest_observations=obs_schemas,
                inferred_health_status=inferred,
            )

    def get_statistics(self) -> RecoveryStatistics:
        self.ensure_schema()
        by_status: dict[str, int] = {}
        total = 0
        try:
            with transaction_scope(self.incident_service.session_factory) as session:
                rows = list(session.scalars(select(RecoveryVerificationRecord)).all())
                total = len(rows)
                for r in rows:
                    by_status[r.status] = by_status.get(r.status, 0) + 1
        except SQLAlchemyError:
            pass
        return RecoveryStatistics(
            total_verifications=total,
            by_status=by_status,
            recovered_count=self.stats.recovered_count,
            partially_recovered_count=self.stats.partially_recovered_count,
            not_recovered_count=self.stats.not_recovered_count,
            inconclusive_count=self.stats.inconclusive_count,
            failed_or_timed_out_count=self.stats.failed_or_timed_out_count,
            incidents_auto_resolved=self.stats.incidents_auto_resolved,
            regressions_detected=self.stats.regressions_detected,
        )

    def get_health(self) -> dict[str, Any]:
        return {
            "status": "ok" if self.incident_service.is_database_reachable() else "degraded",
            "database_reachable": self.incident_service.is_database_reachable(),
            "ollama_dependency": "NOT_REQUIRED",
            "publisher_stats": {
                "published": self.publisher.stats.published,
                "duplicates_skipped": self.publisher.stats.duplicates_skipped,
                "failures": self.publisher.stats.failures,
                "reconnects": self.publisher.stats.reconnects,
            },
            "checked_at": datetime.now(UTC).isoformat(),
        }
