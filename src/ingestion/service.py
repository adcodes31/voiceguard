"""Ingestion service coordinating validation, normalization, idempotency, and execution."""

from __future__ import annotations

import time
from typing import Any

from src.core.config import Settings
from src.core.exceptions import QueueBackpressureError
from src.core.interfaces import JobQueueProtocol
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.validator import InputValidator
from src.observability.metrics import MetricsCollector
from src.persistence.repository import AuditRepository
from src.workers.worker_pool import WorkerPool


class IngestionService:
    """Coordinates transcript validation, normalization, durable persistence, and queueing."""

    def __init__(
        self,
        settings: Settings,
        validator: InputValidator,
        normalizer: TranscriptNormalizer,
        repo: AuditRepository,
        queue: JobQueueProtocol,
        worker_pool: WorkerPool,
        metrics: MetricsCollector,
    ) -> None:
        self.settings = settings
        self.validator = validator
        self.normalizer = normalizer
        self.repo = repo
        self.queue = queue
        self.worker_pool = worker_pool
        self.metrics = metrics

    def submit_transcript(
        self,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
        sync: bool = True,
        batch_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate, normalize, persist idempotently, and either audit inline or enqueue."""
        raw_input = self.validator.validate(payload)
        normalized = self.normalizer.normalize(raw_input)

        transcript_id, job_id, existing_audit_id, created_new = self.repo.create_or_get_submission(
            raw_input=raw_input,
            normalized=normalized,
            idempotency_key=idempotency_key,
            batch_id=batch_id,
            max_retries=self.settings.job_max_retries,
        )
        self.metrics.record_ingestion(is_replay=not created_new)

        if not created_new:
            if existing_audit_id:
                report = self.repo.get_audit_report(existing_audit_id)
                return {
                    "idempotent_replay": True,
                    "transcript_id": transcript_id,
                    "job_id": job_id,
                    "audit_id": existing_audit_id,
                    "status": "COMPLETED",
                    "audit": report,
                }
            # Accepted earlier, not yet finished: try inline or wait briefly for active worker
            if sync:
                audit_id = self.worker_pool.process_job(job_id, worker_id="sync-replay")
                if not audit_id:
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        job_state = self.repo.get_job_status(job_id)
                        audit_id = job_state.get("audit_id")
                        if audit_id or job_state["status"] in ("COMPLETED", "DEAD_LETTER"):
                            break
                        time.sleep(0.01)
                if audit_id:
                    return {
                        "idempotent_replay": True,
                        "transcript_id": transcript_id,
                        "job_id": job_id,
                        "audit_id": audit_id,
                        "status": "COMPLETED",
                        "audit": self.repo.get_audit_report(audit_id),
                    }
            return {
                "idempotent_replay": True,
                "transcript_id": transcript_id,
                "job_id": job_id,
                "audit_id": None,
                "status": self.repo.get_job_status(job_id)["status"],
                "audit": None,
            }

        if sync:
            audit_id = self.worker_pool.process_job(job_id, worker_id="sync-inline")
            if audit_id:
                return {
                    "idempotent_replay": False,
                    "transcript_id": transcript_id,
                    "job_id": job_id,
                    "audit_id": audit_id,
                    "status": "COMPLETED",
                    "audit": self.repo.get_audit_report(audit_id),
                }
            job_status = self.repo.get_job_status(job_id)
            return {
                "idempotent_replay": False,
                "transcript_id": transcript_id,
                "job_id": job_id,
                "audit_id": job_status.get("audit_id"),
                "status": job_status["status"],
                "audit": None,
            }

        try:
            self.queue.enqueue(job_id)
            self.metrics.set_queue_depth(self.queue.size())
        except QueueBackpressureError:
            # Job stays in DB (PENDING) so sweeper drains it while caller receives 503
            raise

        return {
            "idempotent_replay": False,
            "transcript_id": transcript_id,
            "job_id": job_id,
            "audit_id": None,
            "status": "PENDING",
            "audit": None,
        }

    def submit_batch(
        self,
        items: list[dict[str, Any]],
        batch_name: str = "batch-audit",
        sync: bool = False,
    ) -> dict[str, Any]:
        """Validate all items upfront (Invariant 1), then persist batch and enqueue/process."""
        if not items:
            self.validator.validate({"turns": []})  # triggers TranscriptValidationError

        validated_pairs = []
        for item in items:
            raw_input = self.validator.validate(item)
            normalized = self.normalizer.normalize(raw_input)
            validated_pairs.append((raw_input, normalized))

        if not sync and (self.queue.size() + len(validated_pairs)) > self.queue.capacity():
            raise QueueBackpressureError(
                "Audit processing queue lacks capacity for this batch; retry shortly.",
                details={
                    "batch_size": len(validated_pairs),
                    "queue_depth": self.queue.size(),
                    "queue_capacity": self.queue.capacity(),
                },
            )

        batch_id, job_ids = self.repo.create_batch_submissions(
            batch_name=batch_name,
            items=validated_pairs,
            max_retries=self.settings.job_max_retries,
        )
        for _ in job_ids:
            self.metrics.record_ingestion(is_replay=False)

        if sync:
            for job_id in job_ids:
                self.worker_pool.process_job(job_id, worker_id="batch-sync")
        else:
            for job_id in job_ids:
                self.queue.enqueue(job_id)
            self.metrics.set_queue_depth(self.queue.size())

        return self.repo.get_batch(batch_id)
