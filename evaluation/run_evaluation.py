"""Unified entrypoint for running SentinelOps platform & historical dataset benchmarks."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"


def _backend_python() -> str:
    venv_win = BACKEND_DIR / ".venv" / "Scripts" / "python.exe"
    if venv_win.exists():
        return str(venv_win)
    venv_posix = BACKEND_DIR / ".venv" / "bin" / "python"
    if venv_posix.exists():
        return str(venv_posix)
    return sys.executable


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SentinelOps Evaluation & Benchmark Launcher")
    parser.add_argument(
        "--mode",
        choices=("suites", "detection-generalization"),
        default="suites",
        help="Run end-to-end platform evaluation suites or historical detection benchmark.",
    )
    parser.add_argument("--suite", default="full", help="Suite name when --mode suites is used (default: full).")
    parser.add_argument("--list", action="store_true", help="List available suites when --mode suites is used.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducible splits (default: 42).")
    parser.add_argument("--no-live-llm", action="store_true", help="Skip live Ollama llama3.2:3b inference.")
    parser.add_argument("--write-reports", action="store_true", help="Write evaluation artifacts under metrics/.")
    args = parser.parse_args(argv)

    py = _backend_python()
    if args.mode == "detection-generalization":
        cmd = [py, "-m", "app.evaluation.detection_generalization_benchmark"]
    elif args.list:
        cmd = [py, "-m", "app.evaluation.cli", "list"]
    else:
        cmd = [py, "-m", "app.evaluation.cli", "run", "--suite", args.suite, "--seed", str(args.seed)]
        if args.no_live_llm:
            cmd.append("--no-live-llm")
        if args.write_reports:
            cmd.append("--write-reports")

    return subprocess.call(cmd, cwd=BACKEND_DIR)


if __name__ == "__main__":
    raise SystemExit(main())
