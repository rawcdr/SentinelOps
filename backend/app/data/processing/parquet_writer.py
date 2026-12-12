"""Streaming Parquet writer using PyArrow batch appends."""

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq
from pydantic import BaseModel

from app.data.processing.streaming import chunked_iter


def _serialize_record(record: BaseModel) -> dict[str, Any]:
    data = record.model_dump(mode="json")
    for key, value in list(data.items()):
        if isinstance(value, dict | list):
            data[key] = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return data


def write_models_parquet(
    records: Iterable[BaseModel],
    output_path: Path,
    *,
    batch_size: int = 1000,
) -> int:
    """Stream Pydantic models to a Parquet file in bounded-memory batches."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    writer: pq.ParquetWriter | None = None
    total_written = 0

    try:
        for batch in chunked_iter(records, batch_size=batch_size):
            rows = [_serialize_record(item) for item in batch]
            table = pa.Table.from_pylist(rows)
            if writer is None:
                writer = pq.ParquetWriter(output_path, table.schema, compression="snappy")
            writer.write_table(table)
            total_written += len(rows)
    finally:
        if writer is not None:
            writer.close()

    return total_written
