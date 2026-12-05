"""Analytics overview, precision/recall, and benchmark report endpoints."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request

from src.benchmarks.runner import evaluate_precision_recall, run_full_benchmark_suite

router = APIRouter(prefix="/api/v1", tags=["Analytics & Benchmarks"])


@router.get("/analytics/overview")
def get_overview(request: Request) -> dict[str, Any]:
    container = request.app.state.container
    return container.analytics.get_overview()


@router.get("/analytics/accuracy")
def get_accuracy() -> dict[str, Any]:
    return evaluate_precision_recall(corpus_size=140)


_DATASETS_DIR = Path(__file__).resolve().parents[3] / "datasets"


@router.post("/benchmarks/run")
def run_benchmarks() -> dict[str, Any]:
    return run_full_benchmark_suite(output_dir=_DATASETS_DIR)


@router.get("/benchmarks/latest")
def get_latest_benchmark() -> dict[str, Any]:
    report_path = _DATASETS_DIR / "benchmark_report.json"
    if report_path.exists():
        return json.loads(report_path.read_text(encoding="utf-8"))
    return run_full_benchmark_suite(output_dir=_DATASETS_DIR)
