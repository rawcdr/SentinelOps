"""Deterministic event correlation engine grouping signals into incident candidates."""

from app.data.normalization.timestamps import build_deterministic_id
from app.detection.correlation.correlation_rules import evaluate_signal_against_candidate
from app.detection.correlation.incident_candidate import CandidateLifecycleStore
from app.detection.correlation.service_graph import ServiceDependencyGraph
from app.detection.correlation.time_window import BoundedSignalWindow
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.detection.scoring.confidence import compute_confidence
from app.detection.scoring.severity import compute_severity, max_severity


class CorrelationEngine:
    """Groups correlated DetectionSignals into deduplicated CorrelatedIncidentCandidates."""

    def __init__(
        self,
        *,
        window_seconds: int = 180,
        cooldown_seconds: int = 300,
        service_graph: ServiceDependencyGraph | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.graph = service_graph or ServiceDependencyGraph()
        self.signal_window = BoundedSignalWindow(window_seconds=window_seconds)
        self.store = CandidateLifecycleStore(
            window_seconds=window_seconds,
            cooldown_seconds=cooldown_seconds,
        )
        self.duplicate_updates_suppressed = 0

    def process_signal(self, signal: DetectionSignal) -> tuple[CorrelatedIncidentCandidate, bool]:
        """Correlate ``signal`` into a new or updated candidate; returns (candidate, should_publish)."""
        self.signal_window.add(signal)
        active = self.store.active_candidates(signal.timestamp)

        best_candidate: CorrelatedIncidentCandidate | None = None
        best_reasons: list[str] = []
        best_strength = 0.0
        best_uncertain: list[str] = []

        for cand in active:
            match = evaluate_signal_against_candidate(
                signal,
                cand,
                window_seconds=self.window_seconds,
                graph=self.graph,
            )
            if match.matched and match.strength > best_strength:
                best_candidate = cand
                best_reasons = match.reasons
                best_strength = match.strength
                best_uncertain = match.uncertain_notes

        if best_candidate is None:
            entity = signal.service_name or signal.host or signal.resource_id or signal.source_dataset or "unknown"
            epoch_bucket = int(signal.timestamp.timestamp()) // max(1, self.window_seconds)
            cid = "cand_" + build_deterministic_id(
                entity,
                signal.anomaly_type,
                str(epoch_bucket),
                length=16,
            )
            services = [signal.service_name] if signal.service_name else []
            resources = [r for r in (signal.host, signal.resource_id) if r]
            uncertain = []
            if not signal.service_name:
                uncertain.append("Signal lacks explicit service_name; correlated on host/source.")

            cand = CorrelatedIncidentCandidate(
                candidate_id=cid,
                first_seen=signal.timestamp,
                last_seen=signal.timestamp,
                affected_services=services,
                affected_resources=resources,
                detection_signals=[signal],
                related_event_ids=list(dict.fromkeys([signal.event_id, *signal.evidence_ids])),
                correlation_reasons=[f"initial_trigger:{signal.detector_id}:{signal.anomaly_type}"],
                probable_symptoms=[signal.anomaly_type],
                severity=signal.severity,
                confidence=signal.confidence,
                status="OPEN",
                metadata={
                    "correlation_window_seconds": self.window_seconds,
                    "confidence_method": signal.metadata.get("confidence_method", "heuristic"),
                    "uncertain_evidence": uncertain,
                },
            )
            should_pub = self.store.upsert(cand)
            return cand, should_pub

        # Merge into existing active candidate
        existing_sig_ids = {s.signal_id for s in best_candidate.detection_signals}
        new_signals = list(best_candidate.detection_signals)
        if signal.signal_id not in existing_sig_ids:
            new_signals.append(signal)

        services = sorted(
            {
                *best_candidate.affected_services,
                *([signal.service_name] if signal.service_name else []),
            }
        )
        resources = sorted(
            {
                *best_candidate.affected_resources,
                *([r for r in (signal.host, signal.resource_id) if r]),
            }
        )
        symptoms = sorted({*best_candidate.probable_symptoms, signal.anomaly_type})
        rel_events = list(dict.fromkeys([*best_candidate.related_event_ids, signal.event_id, *signal.evidence_ids]))
        reasons = list(dict.fromkeys([*best_candidate.correlation_reasons, *best_reasons]))
        prev_uncertain = list(best_candidate.metadata.get("uncertain_evidence", []))
        uncertain_all = list(dict.fromkeys([*prev_uncertain, *best_uncertain]))

        dur_s = max(0.0, (signal.timestamp - best_candidate.first_seen).total_seconds())
        max_crit = max((self.graph.criticality(s) for s in services), default=1.0)
        indep_detectors = len({s.detector_id for s in new_signals})
        agg_sev, sev_score = compute_severity(
            magnitude_ratio=1.25 + (0.15 * len(services)),
            duration_seconds=dur_s,
            affected_services_count=max(1, len(services)),
            criticality_weight=max_crit,
            correlated_signals_count=len(new_signals),
            floor_severity=max_severity([best_candidate.severity, signal.severity]),
        )
        conf, conf_method, breakdown = compute_confidence(
            data_completeness=1.0 if services else 0.8,
            independent_signals=indep_detectors,
            correlation_strength=max(best_strength, 0.5),
            missing_or_contradictory_penalty=0.05 if uncertain_all else 0.0,
        )
        updated = best_candidate.model_copy(
            update={
                "last_seen": max(best_candidate.last_seen, signal.timestamp),
                "affected_services": services,
                "affected_resources": resources,
                "detection_signals": new_signals[-50:],
                "related_event_ids": rel_events[-100:],
                "correlation_reasons": reasons,
                "probable_symptoms": symptoms,
                "severity": agg_sev,
                "confidence": conf,
                "status": "UPDATED",
                "metadata": {
                    **best_candidate.metadata,
                    "severity_score": sev_score,
                    "confidence_method": conf_method,
                    "confidence_breakdown": breakdown,
                    "uncertain_evidence": uncertain_all,
                },
            }
        )
        should_pub = self.store.upsert(updated)
        if not should_pub:
            self.duplicate_updates_suppressed += 1
        return updated, should_pub
