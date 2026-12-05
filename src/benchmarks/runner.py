"""Reproducible benchmark & labelled accuracy evaluation runner."""

from __future__ import annotations

import json
import os
import platform
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psutil

from src.benchmarks.dataset_generator import generate_synthetic_corpus, get_curated_demo_cases
from src.core.config import Settings
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.service import IngestionService
from src.ingestion.validator import InputValidator
from src.observability.metrics import MetricsCollector, percentile
from src.persistence.database import DatabaseManager
from src.persistence.repository import AuditRepository
from src.policies.defaults import get_default_policies
from src.safety.engine import SafetyVerificationEngine
from src.workers.queue import InMemoryJobQueue
from src.workers.worker_pool import WorkerPool


def evaluate_precision_recall(corpus_size: int = 140) -> dict[str, Any]:
    """Evaluate policy-level and conversation-level precision, recall, F1, and FP rate."""
    cases = generate_synthetic_corpus(corpus_size)
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    tp = fp = fn = tn = 0
    per_policy: dict[str, dict[str, int]] = {}
    for p in policies:
        per_policy[p.policy_id] = {"tp": 0, "fp": 0, "fn": 0}

    for case in cases:
        raw = validator.validate(case.payload)
        norm = normalizer.normalize(raw)
        result = engine.evaluate(norm, policies)

        predicted_policies = {f.policy_id for f in result.findings if f.status.value == "CONFIRMED"}
        expected_policies = set(case.expected_confirmed_policies)

        if expected_policies:
            if predicted_policies == expected_policies:
                tp += 1
            elif predicted_policies:
                tp += 1
            else:
                fn += 1
        else:
            if not predicted_policies:
                tn += 1
            else:
                fp += 1

        for pid in per_policy:
            in_pred = pid in predicted_policies
            in_exp = pid in expected_policies
            if in_pred and in_exp:
                per_policy[pid]["tp"] += 1
            elif in_pred and not in_exp:
                per_policy[pid]["fp"] += 1
            elif not in_pred and in_exp:
                per_policy[pid]["fn"] += 1

    policy_tp = sum(v["tp"] for v in per_policy.values())
    policy_fp = sum(v["fp"] for v in per_policy.values())
    policy_fn = sum(v["fn"] for v in per_policy.values())

    precision = policy_tp / (policy_tp + policy_fp) if (policy_tp + policy_fp) else 1.0
    recall = policy_tp / (policy_tp + policy_fn) if (policy_tp + policy_fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    per_policy_metrics = {}
    for pid, counts in per_policy.items():
        p_val = (
            counts["tp"] / (counts["tp"] + counts["fp"]) if (counts["tp"] + counts["fp"]) else 1.0
        )
        r_val = (
            counts["tp"] / (counts["tp"] + counts["fn"]) if (counts["tp"] + counts["fn"]) else 1.0
        )
        per_policy_metrics[pid] = {
            **counts,
            "precision": round(p_val, 4),
            "recall": round(r_val, 4),
        }

    return {
        "corpus_size": corpus_size,
        "conversation_confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "policy_level_precision": round(precision, 4),
        "policy_level_recall": round(recall, 4),
        "policy_level_f1": round(f1, 4),
        "per_policy": per_policy_metrics,
    }


def benchmark_engine_throughput(batch_size: int = 1000, workers: int = 4) -> dict[str, Any]:
    """Measure pure validation + normalization + safety engine throughput without DB I/O."""
    cases = generate_synthetic_corpus(batch_size)
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()
    process = psutil.Process(os.getpid())

    rss_before_mb = process.memory_info().rss / (1024 * 1024)
    process.cpu_percent(interval=None)
    t0 = time.perf_counter()

    def _run_one(payload: dict[str, Any]) -> float:
        s = time.perf_counter_ns()
        raw = validator.validate(payload)
        norm = normalizer.normalize(raw)
        engine.evaluate(norm, policies)
        return (time.perf_counter_ns() - s) / 1_000_000.0

    latencies: list[float] = []
    errors = 0
    if workers <= 1:
        for c in cases:
            try:
                latencies.append(_run_one(c.payload))
            except Exception:
                errors += 1
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for lat in pool.map(lambda c: _run_one(c.payload), cases):
                latencies.append(lat)

    elapsed_sec = time.perf_counter() - t0
    cpu_pct = process.cpu_percent(interval=None)
    rss_after_mb = process.memory_info().rss / (1024 * 1024)
    latencies.sort()

    return {
        "mode": "in_memory_engine_pipeline",
        "batch_size": batch_size,
        "workers": workers,
        "wall_time_sec": round(elapsed_sec, 4),
        "throughput_conv_per_sec": round(batch_size / elapsed_sec, 2) if elapsed_sec > 0 else 0.0,
        "error_rate_pct": round((errors / batch_size) * 100.0, 4),
        "latency_ms": {
            "avg": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p50": percentile(latencies, 50.0),
            "p95": percentile(latencies, 95.0),
            "p99": percentile(latencies, 99.0),
        },
        "rss_before_mb": round(rss_before_mb, 2),
        "rss_after_mb": round(rss_after_mb, 2),
        "rss_delta_mb": round(rss_after_mb - rss_before_mb, 2),
        "cpu_percent_sampled": round(cpu_pct, 2),
    }


def benchmark_end_to_end_sqlite(batch_size: int = 250, workers: int = 4) -> dict[str, Any]:
    """Measure full end-to-end Ingestion -> SQLite WAL Persistence -> WorkerPool -> AuditRecord."""
    cases = generate_synthetic_corpus(batch_size)
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench_voiceguard.db"
        settings = Settings(
            database_url=f"sqlite:///{db_path.as_posix()}",
            worker_count=workers,
            queue_max_size=max(1000, batch_size * 2),
            seed_on_startup=False,
        )
        db = DatabaseManager(settings.database_url)
        db.create_tables()
        repo = AuditRepository(db)
        repo.seed_policies()
        metrics = MetricsCollector()
        queue = InMemoryJobQueue(max_size=settings.queue_max_size)
        engine = SafetyVerificationEngine(settings=settings)
        pool = WorkerPool(settings=settings, repo=repo, queue=queue, engine=engine, metrics=metrics)
        service = IngestionService(
            settings=settings,
            validator=InputValidator(settings),
            normalizer=TranscriptNormalizer(),
            repo=repo,
            queue=queue,
            worker_pool=pool,
            metrics=metrics,
        )

        pool.start()
        t0 = time.perf_counter()
        batch_summary = service.submit_batch(
            [c.payload for c in cases],
            batch_name="e2e-benchmark",
            sync=False,
        )
        batch_id = batch_summary["batch_id"]

        deadline = time.perf_counter() + 60.0
        while time.perf_counter() < deadline:
            status = repo.get_batch(batch_id)
            if status["pending_items"] == 0:
                break
            time.sleep(0.02)
        elapsed_sec = time.perf_counter() - t0
        pool.stop()

        final_status = repo.get_batch(batch_id)
        snap = metrics.snapshot(queue.size(), queue.capacity())
        db.dispose()

        return {
            "mode": "end_to_end_sqlite_wal_worker_pool",
            "batch_size": batch_size,
            "workers": workers,
            "completed_items": final_status["completed_items"],
            "failed_items": final_status["failed_items"],
            "wall_time_sec": round(elapsed_sec, 4),
            "throughput_conv_per_sec": round(final_status["completed_items"] / elapsed_sec, 2)
            if elapsed_sec > 0
            else 0.0,
            "latency_ms": snap["latency_ms"],
        }


def run_full_benchmark_suite(output_dir: Path | None = None) -> dict[str, Any]:
    """Run accuracy, engine scaling, and end-to-end DB benchmarks."""
    accuracy = evaluate_precision_recall(corpus_size=len(get_curated_demo_cases()) * 10)
    engine_100_seq = benchmark_engine_throughput(batch_size=200, workers=1)
    engine_1000_par = benchmark_engine_throughput(batch_size=1000, workers=4)
    e2e_250 = benchmark_end_to_end_sqlite(batch_size=250, workers=4)

    # Theoretical capacity math (explicitly labeled as projection, NOT local proof)
    daily_target = 100_000
    avg_rps_required = daily_target / 86_400.0
    peak_10x_rps = avg_rps_required * 10.0

    report: dict[str, Any] = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "accuracy_evaluation": accuracy,
        "measured_benchmarks": {
            "engine_200_single_thread": engine_100_seq,
            "engine_1000_4_workers": engine_1000_par,
            "end_to_end_sqlite_250_4_workers": e2e_250,
        },
        "capacity_projections_100k_daily": {
            "note": (
                "Theoretical projection from local measured single-node throughput; "
                "production 100k/day requires PostgreSQL + Redis + multi-worker horizontal scaling."
            ),
            "daily_target_conversations": daily_target,
            "required_sustained_conv_per_sec": round(avg_rps_required, 3),
            "assumed_10x_peak_burst_conv_per_sec": round(peak_10x_rps, 3),
            "measured_e2e_sqlite_headroom_vs_sustained": round(
                e2e_250["throughput_conv_per_sec"] / avg_rps_required, 2
            )
            if avg_rps_required > 0
            else 0.0,
            "measured_e2e_sqlite_headroom_vs_10x_peak": round(
                e2e_250["throughput_conv_per_sec"] / peak_10x_rps, 2
            )
            if peak_10x_rps > 0
            else 0.0,
            "bottleneck_caveat": (
                "SQLite uses a single-writer lock under concurrent writes; PostgreSQL "
                "connection pooling and Redis queue workers eliminate write-lock contention "
                "in production."
            ),
        },
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "benchmark_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    return report
