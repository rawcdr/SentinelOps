"""Read-only dataset directory discovery helpers."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class DatasetDirectoryInfo:
    """Summary of a discovered peripheral dataset directory."""

    name: str
    path: Path
    file_count: int


def discover_datasets(peripherals_dir: Path) -> list[DatasetDirectoryInfo]:
    """Inspect top-level dataset directories under ``peripherals_dir`` without mutating files."""
    if not peripherals_dir.exists() or not peripherals_dir.is_dir():
        return []

    discovered: list[DatasetDirectoryInfo] = []
    for entry in sorted(peripherals_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        file_count = sum(
            1
            for item in entry.rglob("*")
            if item.is_file() and ".git" not in item.parts and ".cache" not in item.parts
        )
        discovered.append(DatasetDirectoryInfo(name=entry.name, path=entry, file_count=file_count))
    return discovered
