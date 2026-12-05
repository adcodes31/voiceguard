"""Dependency injection container and startup demo-seeding logic."""

from __future__ import annotations

from dataclasses import dataclass

from src.analytics.service import AnalyticsService
from src.benchmarks.dataset_generator import get_curated_demo_cases
from src.core.config import Settings
from src.core.interfaces import JobQueueProtocol
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.service import IngestionService
from src.ingestion.validator import InputValidator
from src.observability.logging import configure_logging
from src.observability.metrics import MetricsCollector
from src.persistence.database import DatabaseManager
from src.persistence.repository import AuditRepository
from src.safety.engine import SafetyVerificationEngine
from src.workers.queue import build_job_queue
from src.workers.worker_pool import WorkerPool


@dataclass
class AppContainer:
    settings: Settings
    db: DatabaseManager
    repo: AuditRepository
    queue: JobQueueProtocol
    metrics: MetricsCollector
    engine: SafetyVerificationEngine
    worker_pool: WorkerPool
    ingestion: IngestionService
    analytics: AnalyticsService

    def startup(self) -> None:
        configure_logging(self.settings.log_level)
        self.db.create_tables()
        self.repo.seed_policies()
        if self.settings.seed_on_startup:
            self._seed_demo_dataset_if_empty()
        self.worker_pool.start()

    def shutdown(self) -> None:
        self.worker_pool.stop()
        self.db.dispose()

    def _seed_demo_dataset_if_empty(self) -> None:
        existing = self.repo.list_audits(limit=1)
        if existing["total"] > 0:
            return
        for case in get_curated_demo_cases():
            self.ingestion.submit_transcript(
                payload=case.payload,
                idempotency_key=f"seed-{case.case_id}",
                sync=True,
            )


def build_container(settings: Settings | None = None) -> AppContainer:
    cfg = settings or Settings.from_env()
    db = DatabaseManager(cfg.database_url)
    repo = AuditRepository(db)
    queue = build_job_queue(cfg)
    metrics = MetricsCollector()
    engine = SafetyVerificationEngine(settings=cfg)
    worker_pool = WorkerPool(
        settings=cfg,
        repo=repo,
        queue=queue,
        engine=engine,
        metrics=metrics,
    )
    validator = InputValidator(cfg)
    normalizer = TranscriptNormalizer()
    ingestion = IngestionService(
        settings=cfg,
        validator=validator,
        normalizer=normalizer,
        repo=repo,
        queue=queue,
        worker_pool=worker_pool,
        metrics=metrics,
    )
    analytics = AnalyticsService(db=db, queue=queue, metrics=metrics)
    return AppContainer(
        settings=cfg,
        db=db,
        repo=repo,
        queue=queue,
        metrics=metrics,
        engine=engine,
        worker_pool=worker_pool,
        ingestion=ingestion,
        analytics=analytics,
    )
