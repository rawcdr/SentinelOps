"""Strict deterministic incident state machine and transition validators."""

from app.incidents.schemas.incident import IncidentStatus, TimelineEventType

VALID_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    "OPEN": frozenset({"ACKNOWLEDGED", "INVESTIGATING", "MITIGATING", "RESOLVED"}),
    "ACKNOWLEDGED": frozenset({"INVESTIGATING", "MITIGATING", "RESOLVED"}),
    "INVESTIGATING": frozenset({"MITIGATING", "RESOLVED"}),
    "MITIGATING": frozenset({"INVESTIGATING", "RESOLVED"}),
    # Keep RESOLVED and CLOSED distinct: RESOLVED may close or reopen, CLOSED may only reopen.
    "RESOLVED": frozenset({"CLOSED", "REOPENED"}),
    "CLOSED": frozenset({"REOPENED"}),
    "REOPENED": frozenset({"ACKNOWLEDGED", "INVESTIGATING", "MITIGATING", "RESOLVED"}),
}

STATUS_TO_EVENT_TYPE: dict[IncidentStatus, TimelineEventType] = {
    "ACKNOWLEDGED": "INCIDENT_ACKNOWLEDGED",
    "INVESTIGATING": "INCIDENT_INVESTIGATING",
    "MITIGATING": "INCIDENT_MITIGATING",
    "RESOLVED": "INCIDENT_RESOLVED",
    "CLOSED": "INCIDENT_CLOSED",
    "REOPENED": "INCIDENT_REOPENED",
    "OPEN": "STATUS_CHANGED",
}


class InvalidTransitionError(ValueError):
    """Raised when a requested incident state transition violates the lifecycle graph."""

    def __init__(self, current: str, target: str) -> None:
        self.current = current
        self.target = target
        super().__init__(f"Invalid incident status transition from {current} to {target}")


def validate_transition(current_status: IncidentStatus, target_status: IncidentStatus) -> None:
    """Validate transition from ``current_status`` to ``target_status`` or raise InvalidTransitionError."""
    if current_status == target_status:
        raise InvalidTransitionError(current_status, target_status)
    allowed = VALID_TRANSITIONS.get(current_status, frozenset())
    if target_status not in allowed:
        raise InvalidTransitionError(current_status, target_status)


def event_type_for_status(target_status: IncidentStatus) -> TimelineEventType:
    """Return the canonical append-only timeline event type for ``target_status``."""
    return STATUS_TO_EVENT_TYPE.get(target_status, "STATUS_CHANGED")
