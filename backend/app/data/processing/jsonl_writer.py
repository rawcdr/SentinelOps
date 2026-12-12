"""Streaming JSONL writer and reader for canonical records."""

import json
from collections.abc import Iterable, Iterator
from pathlib import Path

from pydantic import BaseModel


def write_models_jsonl(records: Iterable[BaseModel], output_path: Path) -> int:
    """Write Pydantic v2 models as newline-delimited JSON without buffering all rows."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with output_path.open("w", encoding="utf-8") as handle:
        for item in records:
            handle.write(item.model_dump_json() + "\n")
            count += 1
    return count


def iter_jsonl(path: Path) -> Iterator[dict[str, object]]:
    """Stream parsed JSON objects line by line from a JSONL file."""
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                yield json.loads(stripped)
