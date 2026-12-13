"""Log message, severity, and label normalization utilities."""

import re

from app.data.schemas.log_event import AnomalyLabel, SeverityLevel

_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "TRACE": "TRACE",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "FAILURE": "ERROR",
    "SEVERE": "ERROR",
    "CRIT": "FATAL",
    "CRITICAL": "FATAL",
    "FATAL": "FATAL",
    "ALERT": "FATAL",
    "EMERG": "FATAL",
}

_IP_PORT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_BLK_RE = re.compile(r"\bblk_-?\d+\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_WS_RE = re.compile(r"\s+")


def normalize_severity(raw: str | None) -> SeverityLevel:
    """Map raw severity string to canonical SeverityLevel without fabricating levels."""
    if not raw:
        return "UNKNOWN"
    return _SEVERITY_MAP.get(raw.strip().upper(), "UNKNOWN")


def normalize_log_message(message: str) -> str:
    """Create a whitespace-normalized, entity-redacted form while leaving raw text intact."""
    text = _WS_RE.sub(" ", message).strip()
    text = _UUID_RE.sub("<UUID>", text)
    text = _BLK_RE.sub("<BLK>", text)
    text = _IP_PORT_RE.sub("<IP>", text)
    text = _HEX_RE.sub("<HEX>", text)
    return text


def normalize_anomaly_label(raw: str | None) -> AnomalyLabel | None:
    """Normalize explicit ground-truth log labels."""
    if raw is None:
        return None
    val = raw.strip().lower()
    if val in {"normal", "0", "success", "-"}:
        return "NORMAL"
    if val in {"anomaly", "abnormal", "1", "fail", "failed", "fault"}:
        return "ANOMALY"
    return "ANOMALY" if val else "UNKNOWN"
