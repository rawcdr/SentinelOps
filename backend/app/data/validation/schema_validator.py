"""Pydantic schema validation helpers for canonical data records."""

from pydantic import BaseModel, ValidationError


def validate_canonical_model[T: BaseModel](model_cls: type[T], payload: dict[str, object]) -> T:
    """Validate a raw dictionary against a canonical Pydantic v2 model."""
    try:
        return model_cls.model_validate(payload)
    except ValidationError:
        raise
