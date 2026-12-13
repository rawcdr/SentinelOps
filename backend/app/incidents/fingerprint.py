"""Deterministic incident fingerprinting and ongoing-incident merge rules."""

import hashlib
from datetime import datetime
from typing import Any

from app.database.base import ensure_utc
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.incidents.models import IncidentRecord

_SYMPTOM_FAMILIES: dict[str, str] = {
    "cpu_saturation": "resource_saturation",
    "memory_pressure": "resource_saturation",
    "disk_pressure": "resource_saturation",
    "db_connection_saturation": "database_degradation",
    "api_latency_high": "latency_degradation",
    "trace_slow_span": "latency_degradation",
    "http_error_rate_high": "error_rate_spike",
    "log_error_burst": "error_rate_spike",
    "log_critical_pattern": "error_rate_spike",
    "trace_failed_span": "error_rate_spike",
    "service_unavailable": "availability_loss",
    "statistical_zscore_outlier": "statistical_anomaly",
    "statistical_ewma_drift": "statistical_anomaly",
    "statistical_mean_shift": "statistical_anomaly",
    "ml_isolation_forest_outlier": "multivariate_outlier",
}


def classify_symptom_family(candidate: CorrelatedIncidentCandidate) -> str:
    """Map probable symptoms into a deterministic canonical symptom family."""
    families = sorted({_SYMPTOM_FAMILIES.get(s, s) for s in candidate.probable_symptoms if s})
    # Prefer concrete operational families over generic statistical tags when both exist
    concrete = [f for f in families if f not in {"statistical_anomaly", "multivariate_outlier"}]
    chosen = concrete or families or ["general_anomaly"]
    return "+".join(chosen[:3])


def select_primary_service(candidate: CorrelatedIncidentCandidate) -> str:
    """Choose deterministic primary service from candidate or its highest-impact signals."""
    if candidate.affected_services:
        # Prefer downstream database/payment services last? No: use signal order/earliest affected service cleanly
        counts: dict[str, int] = {}
        for sig in candidate.detection_signals:
            if sig.service_name:
                counts[sig.service_name] = counts.get(sig.service_name, 0) + 1
        if counts:
            return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
        return sorted(candidate.affected_services)[0]
    for sig in candidate.detection_signals:
        if sig.service_name:
            return sig.service_name
        if sig.host:
            return f"host:{sig.host}"
        if sig.resource_id:
            return f"resource:{sig.resource_id}"
    return "unknown-service"


def compute_incident_fingerprint(candidate: CorrelatedIncidentCandidate) -> tuple[str, dict[str, Any]]:
    """Compute a deterministic fingerprint based on services, symptom family, and trace/host keys."""
    primary = select_primary_service(candidate)
    services = sorted({s for s in candidate.affected_services if s} or {primary})
    symptom_family = classify_symptom_family(candidate)

    trace_ids = sorted(
        {str(sig.metadata["trace_id"]) for sig in candidate.detection_signals if sig.metadata.get("trace_id")}
    )
    hosts = sorted({sig.host for sig in candidate.detection_signals if sig.host})

    components = {
        "primary_service": primary,
        "services": services,
        "symptom_family": symptom_family,
    }
    raw_key = f"{primary}|{','.join(services)}|{symptom_family}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]
    return digest, {
        **components,
        "trace_ids": trace_ids[:5],
        "hosts": hosts[:5],
    }


def can_merge_candidate_into_incident(
    candidate: CorrelatedIncidentCandidate,
    candidate_fp: str,
    incident: IncidentRecord,
    *,
    merge_window_seconds: float,
) -> tuple[bool, str]:
    """Check whether ``candidate`` represents the same ongoing incident without merging on time alone."""
    cand_ts = ensure_utc(candidate.first_seen)
    inc_last = ensure_utc(incident.last_seen_at)
    if cand_ts is None or inc_last is None:
        return False, "missing_timestamp"

    gap_seconds = abs((cand_ts - inc_last).total_seconds())
    if gap_seconds > merge_window_seconds:
        return False, f"exceeded_merge_window({gap_seconds:.1f}s>{merge_window_seconds:.1f}s)"

    # 1. Exact deterministic fingerprint match (same services + symptom family)
    if candidate_fp == incident.fingerprint:
        return True, f"exact_fingerprint_match({candidate_fp})"

    # 2. Shared primary service AND same symptom family (within overlapping affected services)
    inc_family = str(incident.metadata_json.get("symptom_family", ""))
    cand_family = classify_symptom_family(candidate)
    cand_services = {s for s in candidate.affected_services if s}
    inc_services = set(incident.affected_services or [])

    if inc_family and inc_family == cand_family and cand_services & inc_services:
        shared = sorted(cand_services & inc_services)
        return True, f"same_symptom_family({cand_family})+shared_service({','.join(shared)})"

    # 3. Shared trace_id across active incident metadata and candidate signals
    cand_traces = {str(sig.metadata["trace_id"]) for sig in candidate.detection_signals if sig.metadata.get("trace_id")}
    inc_traces = set(incident.metadata_json.get("trace_ids", []))
    if cand_traces & inc_traces:
        return True, f"shared_trace_id({sorted(cand_traces & inc_traces)[0]})"

    return False, "unrelated_services_or_symptoms"


def _utc_safe(dt: datetime) -> datetime:
    res = ensure_utc(dt)
    assert res is not None
    return res
