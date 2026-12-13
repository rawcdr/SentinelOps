"""UTC timestamp normalization preserving raw source strings and timezone metadata."""

import hashlib
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

_MIN_VALID_YEAR = 1995
_MAX_VALID_YEAR = 2035

_HDFS_RE = re.compile(r"^(\d{6})\s+(\d{6})$")
_BGL_PRECISE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})-(\d{2})\.(\d{2})\.(\d{2})\.(\d{1,6})$")


@dataclass(frozen=True, slots=True)
class NormalizedTimestamp:
    """Result of normalizing a raw timestamp value to UTC."""

    utc_dt: datetime | None
    raw_value: str | None
    source_timezone: str
    is_anomaly: bool
    error: str | None = None


def build_deterministic_id(*parts: str, length: int = 20) -> str:
    """Create a deterministic SHA-256 identifier prefix from lineage parts."""
    digest = hashlib.sha256("|".join(parts).encode("utf-8", errors="replace")).hexdigest()
    return digest[:length]


def _validate_bounds(dt: datetime, raw_str: str, tz_label: str) -> NormalizedTimestamp:
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    if utc_dt.year < _MIN_VALID_YEAR or utc_dt.year > _MAX_VALID_YEAR:
        return NormalizedTimestamp(
            utc_dt=None,
            raw_value=raw_str,
            source_timezone=tz_label,
            is_anomaly=True,
            error=f"Timestamp year out of valid range: {utc_dt.year}",
        )
    return NormalizedTimestamp(
        utc_dt=utc_dt,
        raw_value=raw_str,
        source_timezone=tz_label,
        is_anomaly=False,
    )


def _apply_default_tz(dt: datetime, tz_label: str, default_tz: str | None) -> tuple[datetime, str]:
    if dt.tzinfo is None and default_tz is not None:
        return dt.replace(tzinfo=ZoneInfo(default_tz)), default_tz
    return dt, tz_label


def normalize_timestamp_utc(
    value: str | int | float | datetime | None,
    *,
    default_tz: str | None = None,
) -> NormalizedTimestamp:
    """Parse common dataset timestamp formats into UTC without guessing missing offsets."""
    if value is None:
        return NormalizedTimestamp(
            utc_dt=None,
            raw_value=None,
            source_timezone="UNSPECIFIED",
            is_anomaly=True,
            error="Missing timestamp",
        )

    if isinstance(value, datetime):
        tz_label = str(value.tzinfo) if value.tzinfo else "UNSPECIFIED"
        adj_dt, adj_tz = _apply_default_tz(value, tz_label, default_tz)
        return _validate_bounds(adj_dt, value.isoformat(), adj_tz)

    if isinstance(value, int | float):
        if not math.isfinite(float(value)):
            return NormalizedTimestamp(
                utc_dt=None,
                raw_value=str(value),
                source_timezone="UTC",
                is_anomaly=True,
                error="Non-finite numeric timestamp",
            )
        return _parse_numeric_epoch(float(value), str(value))

    raw = str(value).strip()
    if not raw:
        return NormalizedTimestamp(
            utc_dt=None,
            raw_value=raw,
            source_timezone="UNSPECIFIED",
            is_anomaly=True,
            error="Empty timestamp string",
        )

    # Pure numeric string (seconds, ms, or us)
    try:
        num = float(raw)
        if math.isfinite(num):
            return _parse_numeric_epoch(num, raw)
    except ValueError:
        pass

    # HDFS format: YYMMDD HHMMSS (no timezone in source)
    m_hdfs = _HDFS_RE.match(raw)
    if m_hdfs:
        dt = datetime.strptime(f"{m_hdfs.group(1)} {m_hdfs.group(2)}", "%y%m%d %H%M%S")
        adj_dt, adj_tz = _apply_default_tz(dt, "UNSPECIFIED", default_tz)
        return _validate_bounds(adj_dt, raw, adj_tz)

    # BGL format: YYYY-MM-DD-HH.MM.SS.ffffff
    m_bgl = _BGL_PRECISE_RE.match(raw)
    if m_bgl:
        y, mo, d, h, mi, s, us = m_bgl.groups()
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), int(us.ljust(6, "0")))
        adj_dt, adj_tz = _apply_default_tz(dt, "UNSPECIFIED", default_tz)
        return _validate_bounds(adj_dt, raw, adj_tz)

    # ISO-8601 (with or without Z / offset)
    iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(iso_candidate)
        tz_label = "UTC" if dt.tzinfo is not None else "UNSPECIFIED"
        adj_dt, adj_tz = _apply_default_tz(dt, tz_label, default_tz)
        return _validate_bounds(adj_dt, raw, adj_tz)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    ):
        try:
            dt = datetime.strptime(raw, fmt)
            adj_dt, adj_tz = _apply_default_tz(dt, "UNSPECIFIED", default_tz)
            return _validate_bounds(adj_dt, raw, adj_tz)
        except ValueError:
            continue

    return NormalizedTimestamp(
        utc_dt=None,
        raw_value=raw,
        source_timezone="UNSPECIFIED",
        is_anomaly=True,
        error=f"Unrecognized timestamp format: {raw!r}",
    )


def _parse_numeric_epoch(num: float, raw_str: str) -> NormalizedTimestamp:
    abs_num = abs(num)
    if abs_num >= 1e15:  # microseconds
        seconds = num / 1_000_000.0
    elif abs_num >= 1e12:  # milliseconds
        seconds = num / 1_000.0
    else:  # seconds
        seconds = num
    try:
        dt = datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        return NormalizedTimestamp(
            utc_dt=None,
            raw_value=raw_str,
            source_timezone="UTC",
            is_anomaly=True,
            error=str(exc),
        )
    return _validate_bounds(dt, raw_str, "UTC")
