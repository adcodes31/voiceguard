"""Thread-safe latency, throughput, queue depth, and Prometheus metrics collector."""

from __future__ import annotations

import threading
from collections import deque

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    idx = (pct / 100.0) * (len(sorted_values) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = idx - lo
    val = sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac
    return round(val, 3)


class MetricsCollector:
    """Tracks operational counters and sliding-window latency statistics."""

    def __init__(self, window_size: int = 5000) -> None:
        self._lock = threading.Lock()
        self._latencies_ms: deque[float] = deque(maxlen=window_size)
        self.registry = CollectorRegistry()
        self.ingested_total = Counter(
            "voiceguard_transcripts_ingested_total",
            "Total transcripts accepted",
            registry=self.registry,
        )
        self.duplicates_total = Counter(
            "voiceguard_idempotent_replays_total",
            "Total idempotent duplicate replays",
            registry=self.registry,
        )
        self.audits_completed_total = Counter(
            "voiceguard_audits_completed_total",
            "Total completed audits",
            registry=self.registry,
        )
        self.audit_errors_total = Counter(
            "voiceguard_audit_errors_total",
            "Total failed audit executions",
            registry=self.registry,
        )
        self.violations_confirmed_total = Counter(
            "voiceguard_violations_confirmed_total",
            "Total confirmed policy violations",
            registry=self.registry,
        )
        self.queue_depth_gauge = Gauge(
            "voiceguard_queue_depth",
            "Current audit job queue depth",
            registry=self.registry,
        )
        self.audit_latency_hist = Histogram(
            "voiceguard_audit_duration_ms",
            "Audit evaluation duration in milliseconds",
            buckets=(1, 2, 5, 10, 25, 50, 100, 250, 500, 1000),
            registry=self.registry,
        )
        self._completed_count = 0
        self._error_count = 0

    def record_ingestion(self, is_replay: bool) -> None:
        if is_replay:
            self.duplicates_total.inc()
        else:
            self.ingested_total.inc()

    def record_audit_success(self, duration_ms: float, confirmed_violations: int) -> None:
        self.audits_completed_total.inc()
        if confirmed_violations > 0:
            self.violations_confirmed_total.inc(confirmed_violations)
        self.audit_latency_hist.observe(duration_ms)
        with self._lock:
            self._latencies_ms.append(duration_ms)
            self._completed_count += 1

    def record_audit_error(self) -> None:
        self.audit_errors_total.inc()
        with self._lock:
            self._error_count += 1

    def set_queue_depth(self, depth: int) -> None:
        self.queue_depth_gauge.set(depth)

    def snapshot(self, queue_depth: int, queue_capacity: int) -> dict:
        with self._lock:
            vals = sorted(self._latencies_ms)
            completed = self._completed_count
            errors = self._error_count
        avg_ms = round(sum(vals) / len(vals), 3) if vals else 0.0
        return {
            "completed_in_process": completed,
            "errors_in_process": errors,
            "queue_depth": queue_depth,
            "queue_capacity": queue_capacity,
            "latency_ms": {
                "avg": avg_ms,
                "p50": percentile(vals, 50.0),
                "p95": percentile(vals, 95.0),
                "p99": percentile(vals, 99.0),
                "sample_size": len(vals),
            },
        }

    def prometheus_payload(self) -> bytes:
        return generate_latest(self.registry)
