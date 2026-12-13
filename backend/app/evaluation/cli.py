"""Reproducible CLI interface for Phase 09 evaluation suites."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import cast

from app.evaluation.registry import SUITE_DESCRIPTIONS
from app.evaluation.report_generator import export_phase09_artifacts
from app.evaluation.schemas import EvaluationSuiteName
from app.evaluation.service import Phase09EvaluationService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.evaluation.cli",
        description="SentinelOps Phase 09 End-to-End Evaluation & Benchmark CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List available evaluation suites")

    run_p = sub.add_parser("run", help="Execute a Phase 09 evaluation suite")
    run_p.add_argument(
        "--suite",
        required=True,
        choices=list(SUITE_DESCRIPTIONS.keys()),
        help="Suite identifier to execute",
    )
    run_p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    run_p.add_argument(
        "--no-live-llm",
        action="store_true",
        help="Skip live Ollama llama3.2:3b inference even if reachable",
    )
    run_p.add_argument(
        "--write-reports",
        action="store_true",
        help="Export CSVs, JSONs, and Markdown reports to metrics/phase_09_evaluation & metrics/reports",
    )
    run_p.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional custom output directory overriding metrics/phase_09_evaluation",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list":
        for name, desc in SUITE_DESCRIPTIONS.items():
            print(f"{name:20s} {desc}")
        return 0

    svc = Phase09EvaluationService()
    suite = cast(EvaluationSuiteName, args.suite)
    report = svc.run_suite(
        suite,
        seed=int(args.seed),
        include_live_llm=not bool(args.no_live_llm),
    )

    if args.write_reports:
        metrics_root = svc.settings.resolved_metrics_dir
        phase09_dir = args.out_dir or (metrics_root / "phase_09_evaluation")
        reports_dir = metrics_root / "reports"
        written = export_phase09_artifacts(report, phase09_dir=phase09_dir, reports_dir=reports_dir)
        print(
            json.dumps(
                {
                    "experiment_id": report.experiment_id,
                    "suite": report.suite,
                    "written": {k: str(v) for k, v in written.items()},
                },
                indent=2,
            )
        )
    else:
        print(report.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
