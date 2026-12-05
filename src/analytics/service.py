"""Analytics service computing overview KPIs, distributions, and precision/recall metrics."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select

from src.core.interfaces import JobQueueProtocol
from src.observability.metrics import MetricsCollector
from src.persistence.database import DatabaseManager
from src.persistence.models import AuditFindingORM, AuditJobORM, AuditRecordORM


class AnalyticsService:
    """Read-only analytical aggregations over persisted audits, jobs, and findings."""

    def __init__(
        self,
        db: DatabaseManager,
        queue: JobQueueProtocol,
        metrics: MetricsCollector,
    ) -> None:
        self.db = db
        self.queue = queue
        self.metrics = metrics

    def get_overview(self) -> dict[str, Any]:
        with self.db.session_scope() as session:
            total_audits = session.scalar(select(func.count(AuditRecordORM.id))) or 0
            compliant_audits = (
                session.scalar(
                    select(func.count(AuditRecordORM.id)).where(
                        AuditRecordORM.compliance_passed.is_(True)
                    )
                )
                or 0
            )
            total_confirmed = (
                session.scalar(
                    select(func.count(AuditFindingORM.id)).where(
                        AuditFindingORM.status == "CONFIRMED"
                    )
                )
                or 0
            )
            critical_violations = (
                session.scalar(
                    select(func.count(AuditFindingORM.id)).where(
                        AuditFindingORM.status == "CONFIRMED",
                        AuditFindingORM.severity == "CRITICAL",
                    )
                )
                or 0
            )
            avg_risk = session.scalar(select(func.avg(AuditRecordORM.risk_score))) or 0.0

            job_rows = session.execute(
                select(AuditJobORM.status, func.count(AuditJobORM.id)).group_by(AuditJobORM.status)
            ).all()
            job_status_counts = {status: count for status, count in job_rows}

            cat_rows = session.execute(
                select(AuditFindingORM.category, func.count(AuditFindingORM.id))
                .where(AuditFindingORM.status == "CONFIRMED")
                .group_by(AuditFindingORM.category)
            ).all()
            violations_by_category = {cat: count for cat, count in cat_rows}

            sev_rows = session.execute(
                select(AuditFindingORM.severity, func.count(AuditFindingORM.id))
                .where(AuditFindingORM.status == "CONFIRMED")
                .group_by(AuditFindingORM.severity)
            ).all()
            violations_by_severity = {sev: count for sev, count in sev_rows}

            ind_rows = session.execute(
                select(AuditRecordORM.industry, func.count(AuditRecordORM.id)).group_by(
                    AuditRecordORM.industry
                )
            ).all()
            audits_by_industry = {ind: count for ind, count in ind_rows}

            status_rows = session.execute(
                select(AuditFindingORM.status, func.count(AuditFindingORM.id)).group_by(
                    AuditFindingORM.status
                )
            ).all()
            findings_by_status = {st: count for st, count in status_rows}

            latencies = sorted(
                session.scalars(
                    select(AuditRecordORM.processing_ms)
                    .order_by(AuditRecordORM.created_at.desc())
                    .limit(1000)
                ).all()
            )

        compliance_rate = (
            round((compliant_audits / total_audits) * 100.0, 2) if total_audits > 0 else 100.0
        )
        runtime_metrics = self.metrics.snapshot(
            queue_depth=self.queue.size(),
            queue_capacity=self.queue.capacity(),
        )
        # If process just restarted with seeded DB rows, fall back to persisted processing_ms stats
        if runtime_metrics["latency_ms"]["sample_size"] == 0 and latencies:
            from src.observability.metrics import percentile

            runtime_metrics["latency_ms"] = {
                "avg": round(sum(latencies) / len(latencies), 3),
                "p50": percentile(latencies, 50.0),
                "p95": percentile(latencies, 95.0),
                "p99": percentile(latencies, 99.0),
                "sample_size": len(latencies),
            }

        return {
            "total_conversations_audited": total_audits,
            "compliant_conversations": compliant_audits,
            "compliance_rate_pct": compliance_rate,
            "total_confirmed_violations": total_confirmed,
            "critical_violations": critical_violations,
            "average_risk_score": round(float(avg_risk), 2),
            "job_status_counts": job_status_counts,
            "violations_by_category": violations_by_category,
            "violations_by_severity": violations_by_severity,
            "audits_by_industry": audits_by_industry,
            "findings_by_status": findings_by_status,
            "runtime_metrics": runtime_metrics,
        }
