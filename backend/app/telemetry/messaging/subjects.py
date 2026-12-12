"""Canonical NATS subjects and stream names for SentinelOps telemetry."""

SUBJECT_LOGS = "telemetry.logs"
SUBJECT_METRICS = "telemetry.metrics"
SUBJECT_TRACES = "telemetry.traces"
SUBJECT_INCIDENTS = "telemetry.incidents"
SUBJECT_ERRORS = "telemetry.ingestion.errors"

TELEMETRY_SUBJECTS: tuple[str, ...] = (
    SUBJECT_LOGS,
    SUBJECT_METRICS,
    SUBJECT_TRACES,
    SUBJECT_INCIDENTS,
)

SUBJECT_FOR_EVENT_TYPE: dict[str, str] = {
    "log": SUBJECT_LOGS,
    "metric": SUBJECT_METRICS,
    "trace": SUBJECT_TRACES,
    "incident": SUBJECT_INCIDENTS,
    "ingestion_error": SUBJECT_ERRORS,
}
