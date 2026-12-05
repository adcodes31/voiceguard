"""CLI runner for reproducible VoiceGuard performance and accuracy benchmarks."""

from __future__ import annotations

import json
from pathlib import Path

from src.benchmarks.runner import run_full_benchmark_suite


def main() -> None:
    datasets_dir = Path(__file__).resolve().parents[1] / "datasets"
    report = run_full_benchmark_suite(output_dir=datasets_dir)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
