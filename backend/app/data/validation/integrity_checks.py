"""Source integrity and path-safety verification helpers."""

import re
from pathlib import Path

_SAFE_CASE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def validate_safe_identifier(identifier: str) -> str:
    """Reject directory traversal or unsafe characters in case/dataset IDs."""
    if not identifier or not _SAFE_CASE_RE.fullmatch(identifier) or ".." in identifier:
        raise ValueError(f"Unsafe identifier: {identifier!r}")
    return identifier


def ensure_within_directory(base_dir: Path, target: Path) -> Path:
    """Verify ``target`` resolves strictly within ``base_dir``."""
    resolved_base = base_dir.resolve()
    resolved_target = target.resolve()
    if resolved_base != resolved_target and resolved_base not in resolved_target.parents:
        raise ValueError(f"Path escapes base directory: {target}")
    return resolved_target
