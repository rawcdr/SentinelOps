"""Evaluation suite registry, git provenance helpers, and cooperative cancellation."""

from __future__ import annotations

import subprocess
import threading
from pathlib import Path

from app.evaluation.schemas import EvaluationSuiteName


class EvaluationCancelledError(RuntimeError):
    """Raised cleanly when an evaluation run is cancelled between suites."""


SUITE_DESCRIPTIONS: dict[EvaluationSuiteName, str] = {
    "datasets": "Inspect all 8 peripherals datasets, modalities, ground truth & split manifests",
    "detection": "Evaluate Rule, Z-Score, EWMA, Page-Hinkley, IsolationForest & Log detectors cleanly",
    "correlation": "Evaluate pairwise P/R/F1, Purity, ARI, NMI, and anti-temporal-merge rules",
    "investigation": "Evaluate LangGraph RCA & Critic grounding across Synthetic, Held-Out RE2 & Live Ollama",
    "remediation": "Execute 18-case Policy, RBAC separation, hash invalidation, concurrency & rollback matrix",
    "recovery": "Evaluate independent deterministic recovery verifier across SRE-R01..SRE-R10",
    "e2e": "Run 12 full pipeline scenarios from Ingestion through Recovery & Regression Reopen",
    "failure_injection": "Verify NATS, DB, Ollama, Observability, DLQ, Duplicate & Saturation resilience",
    "performance": "Benchmark multi-rate throughput, latency distributions & RSS/VRAM footprint",
    "full": "Run all Phase 09 suites sequentially with unified provenance metadata",
}


def resolve_git_commit(repo_root: Path) -> str:
    """Return current HEAD commit SHA or 'unknown' cleanly without failing offline."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    return "unknown"


def check_cancelled(cancel_event: threading.Event | None, *, stage: str) -> None:
    """Abort cleanly if cooperative cancellation has been requested."""
    if cancel_event is not None and cancel_event.is_set():
        raise EvaluationCancelledError(f"Evaluation run cancelled before stage '{stage}'.")
