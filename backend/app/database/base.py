"""SQLAlchemy 2.0 DeclarativeBase and UTC datetime utilities."""

from datetime import UTC, datetime

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Shared DeclarativeBase for all SentinelOps ORM models."""


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize aware/naive datetimes consistently to UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
