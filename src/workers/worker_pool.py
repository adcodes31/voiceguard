"""Worker pool with atomic lease acquisition, retries, dead-lettering, and stale-job recovery."""

from __future__ import annotations

import logging
import threading
import time
import uuid

from src.core.config import Settings
from src.core.exceptions import QueueBackpressureError
from src.core.interfaces import JobQueueProtocol
from src.observability.metrics import MetricsCollector
from src.persistence.repository import AuditRepository
from src.safety.engine import SafetyVerificationEngine

logger = logging.getLogger("voiceguard.workers")


class WorkerPool:
    """Concurrent background worker pool processing durable AuditJobs."""

    def __init__(
        self,
        settings: Settings,
        repo: AuditRepository,
        queue: JobQueueProtocol,
        engine: SafetyVerificationEngine,
        metrics: MetricsCollector,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self.queue = queue
        self.engine = engine
        self.metrics = metrics
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._sweeper_thread: threading.Thread | None = None
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self._stop_event.clear()
        # Recover any leftover pending/expired jobs from previous crash before launching workers
        self.recover_and_enqueue()
        for idx in range(self.settings.worker_count):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"vg-worker-{idx}",
                args=(f"worker-{idx}-{uuid.uuid4().hex[:6]}",),
                daemon=True,
            )
            t.start()
            self._threads.append(t)

        self._sweeper_thread = threading.Thread(
            target=self._sweeper_loop,
            name="vg-recovery-sweeper",
            daemon=True,
        )
        self._sweeper_thread.start()
        self._started = True

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=timeout)
        if self._sweeper_thread:
            self._sweeper_thread.join(timeout=timeout)
        self._threads.clear()
        self._sweeper_thread = None
        self._started = False

    def recover_and_enqueue(self) -> int:
        """Recover expired/pending/failed jobs from durable DB storage (Invariant 6)."""
        job_ids = self.repo.recover_stale_jobs()
        requeued = 0
        for job_id in job_ids:
            try:
                self.queue.enqueue(job_id, timeout=0.05)
                requeued += 1
            except QueueBackpressureError:
                break
        self.metrics.set_queue_depth(self.queue.size())
        return requeued

    def process_job(self, job_id: str, worker_id: str = "inline-worker") -> str | None:
        """Execute a single job under atomic lease lock. Returns audit_id if completed."""
        claimed = self.repo.acquire_job_lease(
            job_id=job_id,
            worker_id=worker_id,
            lease_seconds=self.settings.job_lease_seconds,
        )
        if claimed is None:
            return None

        transcript_id, normalized = claimed
        start_ns = time.perf_counter_ns()
        try:
            policies = self.repo.list_policies()
            evaluation = self.engine.evaluate(normalized, policies)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            audit_id, created_new = self.repo.save_audit_completion(
                job_id=job_id,
                transcript_id=transcript_id,
                evaluation=evaluation,
                processing_ms=elapsed_ms,
            )
            if created_new:
                self.metrics.record_audit_success(elapsed_ms, evaluation.confirmed_count)
            return audit_id
        except Exception as exc:
            self.metrics.record_audit_error()
            new_status = self.repo.mark_job_failed(job_id, str(exc))
            logger.error(
                "Audit job execution failed",
                extra={
                    "extra_fields": {
                        "job_id": job_id,
                        "worker_id": worker_id,
                        "new_status": new_status,
                        "error": str(exc),
                    }
                },
            )
            if new_status == "FAILED" and not self._stop_event.is_set():
                try:
                    self.queue.enqueue(job_id, timeout=0.05)
                except QueueBackpressureError:
                    pass
            return None
        finally:
            self.metrics.set_queue_depth(self.queue.size())

    def _worker_loop(self, worker_id: str) -> None:
        while not self._stop_event.is_set():
            job_id = self.queue.dequeue(timeout=0.2)
            if job_id is None:
                continue
            self.process_job(job_id, worker_id=worker_id)

    def _sweeper_loop(self) -> None:
        interval = max(2.0, min(10.0, self.settings.job_lease_seconds / 3.0))
        while not self._stop_event.wait(interval):
            try:
                self.recover_and_enqueue()
            except Exception as exc:
                logger.warning(
                    "Recovery sweeper tick error",
                    extra={"extra_fields": {"error": str(exc)}},
                )
