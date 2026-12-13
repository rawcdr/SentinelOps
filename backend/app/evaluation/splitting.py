"""Reproducible dataset split loaders and group-isolated split verification."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class GroupedSplits:
    """Leakage-free train/val/test group ID assignment."""

    dataset_id: str
    split_methodology: str
    seed: int
    train_ids: tuple[str, ...]
    val_ids: tuple[str, ...]
    test_ids: tuple[str, ...]


def grouped_train_val_test_split(
    group_ids: list[str],
    *,
    dataset_id: str,
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
    seed: int = 42,
) -> GroupedSplits:
    """Split unique group identifiers deterministically into zero-overlap train/val/test partitions."""
    unique_ordered = sorted(dict.fromkeys(group_ids))
    rng = random.Random(seed)
    shuffled = list(unique_ordered)
    rng.shuffle(shuffled)

    n = len(shuffled)
    if n == 0:
        return GroupedSplits(
            dataset_id=dataset_id,
            split_methodology="empty_input",
            seed=seed,
            train_ids=(),
            val_ids=(),
            test_ids=(),
        )
    if n < 3:
        # Preserve small sample transparency: assign deterministically without fabricating empty splits silently
        return GroupedSplits(
            dataset_id=dataset_id,
            split_methodology="small_sample_direct",
            seed=seed,
            train_ids=tuple(shuffled[: max(0, n - 1)]),
            val_ids=(),
            test_ids=tuple(shuffled[-1:]),
        )

    n_train = max(1, int(round(n * train_ratio)))
    n_val = max(1, int(round(n * val_ratio))) if n >= 3 else 0
    if n_train + n_val >= n:
        n_val = max(0, n - n_train - 1)
    train = tuple(shuffled[:n_train])
    val = tuple(shuffled[n_train : n_train + n_val])
    test = tuple(shuffled[n_train + n_val :])
    verify_disjoint_splits(train, val, test)
    return GroupedSplits(
        dataset_id=dataset_id,
        split_methodology=f"seeded_grouped_{int(train_ratio * 100)}_{int(val_ratio * 100)}",
        seed=seed,
        train_ids=train,
        val_ids=val,
        test_ids=test,
    )


def verify_disjoint_splits(
    train_ids: tuple[str, ...] | list[str],
    val_ids: tuple[str, ...] | list[str],
    test_ids: tuple[str, ...] | list[str],
) -> None:
    """Assert zero entity overlap across train, validation, and test splits."""
    s_train, s_val, s_test = set(train_ids), set(val_ids), set(test_ids)
    if (s_train & s_val) or (s_train & s_test) or (s_val & s_test):
        raise ValueError("Data leakage violation: group IDs overlap across train/val/test splits.")


def load_manifest_splits(manifest_path: Path) -> GroupedSplits:
    """Load an existing Phase 01 benchmark manifest JSON and validate disjoint splits."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    train: list[str] = []
    val: list[str] = []
    test: list[str] = []
    for entry in data.get("splits", []):
        uid = str(entry["unit_id"])
        sp = str(entry["split"])
        if sp == "train":
            train.append(uid)
        elif sp == "val":
            val.append(uid)
        elif sp == "test":
            test.append(uid)
    verify_disjoint_splits(train, val, test)
    return GroupedSplits(
        dataset_id=str(data.get("source_dataset", manifest_path.stem)),
        split_methodology=str(data.get("split_methodology", "manifest")),
        seed=int(data.get("random_seed", 42)),
        train_ids=tuple(train),
        val_ids=tuple(val),
        test_ids=tuple(test),
    )
