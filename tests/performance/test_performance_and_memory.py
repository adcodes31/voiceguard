"""Performance, scaling, concurrency, and memory footprint tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from src.benchmarks.runner import (
    benchmark_end_to_end_sqlite,
    benchmark_engine_throughput,
    evaluate_precision_recall,
)


def test_performance_scaling_and_memory_bounds() -> None:
    small = benchmark_engine_throughput(batch_size=100, workers=1)
    medium = benchmark_engine_throughput(batch_size=500, workers=4)
    assert small["error_rate_pct"] == 0.0
    assert medium["error_rate_pct"] == 0.0
    assert medium["throughput_conv_per_sec"] > 50.0
    assert medium["rss_delta_mb"] < 150.0


def test_performance_e2e_sqlite_worker_pool() -> None:
    e2e = benchmark_end_to_end_sqlite(batch_size=60, workers=4)
    assert e2e["completed_items"] == 60
    assert e2e["failed_items"] == 0
    assert e2e["throughput_conv_per_sec"] > 5.0


def test_accuracy_precision_recall_on_labelled_corpus() -> None:
    metrics = evaluate_precision_recall(corpus_size=140)
    assert metrics["policy_level_precision"] >= 0.95
    assert metrics["policy_level_recall"] >= 0.95


def test_concurrent_api_submissions_stress(client) -> None:
    def _submit(i: int) -> int:
        resp = client.post(
            "/api/v1/audits?sync=true",
            json={
                "external_call_id": f"STRESS-{i}",
                "industry": "banking",
                "turns": [
                    {"speaker": "agent", "text": "Hello, this call may be recorded."},
                    {"speaker": "customer", "text": "Thanks, checking card ending in 4242."},
                ],
            },
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(_submit, range(24)))
    assert all(c == 201 for c in codes)
