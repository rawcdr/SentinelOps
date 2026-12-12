"""Streaming data quality tracker that records anomalies without silent drops."""

from collections import Counter
from datetime import UTC, datetime
from typing import Literal

from app.data.schemas.dataset_metadata import ModalityStatus
from app.data.schemas.validation import ValidationReport


class DataQualityTracker:
    """Accumulates inspection, duplication, missing-field, and error statistics."""

    def __init__(
        self,
        dataset_id: str,
        run_mode: Literal["SAMPLE_RUN", "FULL_DATASET_RUN", "VALIDATION_ONLY"] = "SAMPLE_RUN",
        max_sample_errors: int = 20,
    ) -> None:
        self.dataset_id = dataset_id
        self.run_mode = run_mode
        self.max_sample_errors = max_sample_errors
        self.total_inspected = 0
        self.valid_records = 0
        self.invalid_records = 0
        self.skipped_records = 0
        self.duplicate_records = 0
        self.timestamp_anomalies = 0
        self.normalization_failures = 0
        self.missing_fields: Counter[str] = Counter()
        self.unsupported_fields: set[str] = set()
        self.sample_errors: list[str] = []
        self._seen_keys: set[str] = set()

    def record_valid(self, dedup_key: str, missing_optional: list[str] | None = None) -> bool:
        """Register a valid record; returns False if ``dedup_key`` was already seen."""
        self.total_inspected += 1
        if missing_optional:
            self.missing_fields.update(missing_optional)
        if dedup_key in self._seen_keys:
            self.duplicate_records += 1
            return False
        self._seen_keys.add(dedup_key)
        self.valid_records += 1
        return True

    def record_invalid(
        self,
        reason: str,
        *,
        timestamp_anomaly: bool = False,
        normalization_failure: bool = False,
    ) -> None:
        """Record an invalid record explicitly instead of silently dropping it."""
        self.total_inspected += 1
        self.invalid_records += 1
        if timestamp_anomaly:
            self.timestamp_anomalies += 1
        if normalization_failure:
            self.normalization_failures += 1
        if len(self.sample_errors) < self.max_sample_errors:
            self.sample_errors.append(reason)

    def record_skipped(self, reason: str | None = None) -> None:
        """Record a deliberately skipped line (e.g., blank line or metadata comment)."""
        self.total_inspected += 1
        self.skipped_records += 1
        if reason and len(self.sample_errors) < self.max_sample_errors:
            self.sample_errors.append(reason)

    def add_unsupported_fields(self, fields: list[str]) -> None:
        """Track source columns not mapped into top-level canonical fields."""
        self.unsupported_fields.update(fields)

    def to_report(self, modality_statuses: dict[str, ModalityStatus]) -> ValidationReport:
        """Build a finalized ValidationReport."""
        denom = max(self.total_inspected, 1)
        valid_pct = round((self.valid_records / denom) * 100.0, 2)
        return ValidationReport(
            dataset_id=self.dataset_id,
            run_mode=self.run_mode,
            validated_at=datetime.now(UTC),
            total_inspected=self.total_inspected,
            valid_records=self.valid_records,
            invalid_records=self.invalid_records,
            skipped_records=self.skipped_records,
            duplicate_records=self.duplicate_records,
            timestamp_anomalies=self.timestamp_anomalies,
            normalization_failures=self.normalization_failures,
            missing_field_counts=dict(self.missing_fields),
            unsupported_fields=sorted(self.unsupported_fields),
            modality_statuses=modality_statuses,
            sample_errors=self.sample_errors,
            valid_percentage=valid_pct,
        )
