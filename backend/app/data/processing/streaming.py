"""Chunked streaming and Parquet column projection helpers."""

from collections.abc import Iterable, Iterator
from pathlib import Path

import pyarrow.parquet as pq


def chunked_iter[T](items: Iterable[T], batch_size: int = 1000) -> Iterator[list[T]]:
    """Yield items in fixed-size batches without materializing the full stream."""
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    batch: list[T] = []
    for item in items:
        batch.append(item)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def iter_parquet_batches(
    path: Path,
    *,
    columns: list[str] | None = None,
    batch_size: int = 2048,
) -> Iterator[list[dict[str, object]]]:
    """Stream rows from a Parquet file using PyArrow column projection."""
    pf = pq.ParquetFile(path)
    for batch in pf.iter_batches(batch_size=batch_size, columns=columns):
        yield batch.to_pylist()
