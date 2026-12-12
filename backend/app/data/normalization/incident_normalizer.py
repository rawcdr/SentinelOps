"""Incident / fault ground-truth normalization helpers."""

from app.data.schemas.incident import IncidentSeverity


def normalize_incident_severity(raw: str | None) -> IncidentSeverity:
    """Map explicit incident severity strings without guessing unknown severity."""
    if not raw:
        return "UNKNOWN"
    val = raw.strip().upper()
    if val in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        return val  # type: ignore[return-value]
    return "UNKNOWN"
