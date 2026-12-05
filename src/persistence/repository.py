"""Concurrency-safe repository enforcing idempotency, atomic leases, and immutability."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from src.core.exceptions import (
    AuditNotFoundError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    PolicyNotFoundError,
)
from src.core.models import (
    EvaluationOutput,
    JobStatus,
    NormalizedTranscript,
    PolicyDefinition,
    Severity,
    TranscriptInput,
)
from src.persistence.database import DatabaseManager
from src.persistence.models import (
    AuditEventORM,
    AuditFindingORM,
    AuditJobORM,
    AuditRecordORM,
    BatchJobORM,
    PolicyORM,
    TranscriptORM,
    utcnow,
)
from src.policies.defaults import get_default_policies


def _policy_from_orm(row: PolicyORM) -> PolicyDefinition:
    return PolicyDefinition(
        policy_id=row.policy_id,
        name=row.name,
        category=row.category,
        severity=Severity(row.severity),
        enabled=row.enabled,
        applicable_industries=json.loads(row.applicable_industries_json),
        parameters=json.loads(row.parameters_json),
        remediation=row.remediation,
        description=row.description,
        version=row.version,
        updated_at=row.updated_at,
    )


class AuditRepository:
    """Transactional data-access layer for transcripts, jobs, audits, and policies."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def seed_policies(self) -> None:
        """Insert missing default policies without clobbering user-modified policy settings."""
        defaults = get_default_policies()
        with self.db.session_scope() as session:
            existing_ids = set(session.scalars(select(PolicyORM.policy_id)).all())
            for p in defaults:
                if p.policy_id not in existing_ids:
                    session.add(
                        PolicyORM(
                            policy_id=p.policy_id,
                            name=p.name,
                            category=p.category,
                            severity=p.severity.value,
                            enabled=p.enabled,
                            applicable_industries_json=json.dumps(p.applicable_industries),
                            parameters_json=json.dumps(p.parameters),
                            remediation=p.remediation,
                            description=p.description,
                            version=p.version,
                            updated_at=utcnow(),
                        )
                    )

    def list_policies(self) -> list[PolicyDefinition]:
        with self.db.session_scope() as session:
            rows = session.scalars(select(PolicyORM).order_by(PolicyORM.policy_id)).all()
            return [_policy_from_orm(r) for r in rows]

    def get_policy(self, policy_id: str) -> PolicyDefinition:
        with self.db.session_scope() as session:
            row = session.get(PolicyORM, policy_id)
            if row is None:
                raise PolicyNotFoundError(f"Policy '{policy_id}' not found.")
            return _policy_from_orm(row)

    def update_policy(
        self,
        policy_id: str,
        enabled: bool | None = None,
        severity: Severity | None = None,
        parameters: dict[str, Any] | None = None,
        remediation: str | None = None,
    ) -> PolicyDefinition:
        """Update policy configuration and bump version without mutating audits (Invariant 11)."""
        with self.db.session_scope() as session:
            row = session.get(PolicyORM, policy_id)
            if row is None:
                raise PolicyNotFoundError(f"Policy '{policy_id}' not found.")
            if enabled is not None:
                row.enabled = enabled
            if severity is not None:
                row.severity = severity.value
            if parameters is not None:
                current_params = json.loads(row.parameters_json)
                current_params.update(parameters)
                row.parameters_json = json.dumps(current_params)
            if remediation is not None:
                row.remediation = remediation
            row.version += 1
            row.updated_at = utcnow()
            session.add(
                AuditEventORM(
                    entity_type="policy",
                    entity_id=policy_id,
                    event_type="POLICY_UPDATED",
                    details_json=json.dumps({"version": row.version, "enabled": row.enabled}),
                )
            )
            session.flush()
            return _policy_from_orm(row)

    def create_batch(self, name: str, total_items: int) -> BatchJobORM:
        with self.db.session_scope() as session:
            batch = BatchJobORM(
                id=f"batch-{uuid.uuid4()}",
                name=name,
                total_items=total_items,
                completed_items=0,
                failed_items=0,
                status="PROCESSING" if total_items > 0 else "COMPLETED",
                created_at=utcnow(),
            )
            session.add(batch)
            session.add(
                AuditEventORM(
                    entity_type="batch",
                    entity_id=batch.id,
                    event_type="BATCH_CREATED",
                    details_json=json.dumps({"name": name, "total_items": total_items}),
                )
            )
            session.flush()
            return batch

    def create_batch_submissions(
        self,
        batch_name: str,
        items: list[tuple[TranscriptInput, NormalizedTranscript]],
        max_retries: int = 3,
    ) -> tuple[str, list[str]]:
        """Persist a batch and all its transcripts + pending jobs in a single transaction."""
        now = utcnow()
        batch_id = f"batch-{uuid.uuid4()}"
        batch = BatchJobORM(
            id=batch_id,
            name=batch_name,
            total_items=len(items),
            completed_items=0,
            failed_items=0,
            status="PROCESSING" if items else "COMPLETED",
            created_at=now,
        )
        transcripts: list[TranscriptORM] = []
        jobs: list[AuditJobORM] = []
        events: list[AuditEventORM] = [
            AuditEventORM(
                entity_type="batch",
                entity_id=batch_id,
                event_type="BATCH_CREATED",
                details_json=json.dumps({"name": batch_name, "total_items": len(items)}),
                created_at=now,
            )
        ]
        job_ids: list[str] = []

        for raw_input, normalized in items:
            transcript_id = f"trn-{uuid.uuid4()}"
            job_id = f"job-{uuid.uuid4()}"
            job_ids.append(job_id)
            transcripts.append(
                TranscriptORM(
                    id=transcript_id,
                    external_call_id=normalized.external_call_id,
                    idempotency_key=None,
                    payload_hash=normalized.payload_hash,
                    transcript_hash=normalized.transcript_hash,
                    industry=normalized.industry.value,
                    channel=normalized.channel,
                    language=normalized.language,
                    raw_payload_json=raw_input.model_dump_json(),
                    normalized_payload_json=normalized.model_dump_json(),
                    created_at=now,
                )
            )
            jobs.append(
                AuditJobORM(
                    id=job_id,
                    transcript_id=transcript_id,
                    batch_id=batch_id,
                    status=JobStatus.PENDING.value,
                    attempt_count=0,
                    max_retries=max_retries,
                    created_at=now,
                )
            )
            events.append(
                AuditEventORM(
                    entity_type="job",
                    entity_id=job_id,
                    event_type="JOB_ACCEPTED",
                    details_json=json.dumps(
                        {
                            "transcript_id": transcript_id,
                            "idempotency_key": None,
                            "batch_id": batch_id,
                        }
                    ),
                    created_at=now,
                )
            )

        with self.db.session_scope() as session:
            session.add(batch)
            session.flush()
            session.add_all(transcripts)
            session.flush()
            session.add_all(jobs)
            session.add_all(events)

        return batch_id, job_ids

    def get_batch(self, batch_id: str) -> dict[str, Any]:
        with self.db.session_scope() as session:
            batch = session.get(BatchJobORM, batch_id)
            if batch is None:
                raise AuditNotFoundError(f"Batch '{batch_id}' not found.")
            jobs = session.scalars(
                select(AuditJobORM).where(AuditJobORM.batch_id == batch_id)
            ).all()
            completed = sum(1 for j in jobs if j.status == JobStatus.COMPLETED.value)
            failed = sum(1 for j in jobs if j.status == JobStatus.DEAD_LETTER.value)
            pending = sum(
                1
                for j in jobs
                if j.status
                in {JobStatus.PENDING.value, JobStatus.PROCESSING.value, JobStatus.FAILED.value}
            )
            # Sync counters cleanly
            batch.completed_items = completed
            batch.failed_items = failed
            if pending == 0 and (completed + failed) >= batch.total_items:
                batch.status = "COMPLETED" if failed == 0 else "COMPLETED_WITH_ERRORS"
                if batch.completed_at is None:
                    batch.completed_at = utcnow()

            job_ids = [j.id for j in jobs]
            audits: list[AuditRecordORM] = []
            if job_ids:
                audits = list(
                    session.scalars(
                        select(AuditRecordORM).where(AuditRecordORM.job_id.in_(job_ids))
                    ).all()
                )
            avg_risk = round(sum(a.risk_score for a in audits) / len(audits), 2) if audits else 0.0
            total_confirmed = sum(a.confirmed_count for a in audits)
            critical_audits = sum(1 for a in audits if a.risk_tier == "CRITICAL")

            return {
                "batch_id": batch.id,
                "name": batch.name,
                "status": batch.status,
                "total_items": batch.total_items,
                "completed_items": completed,
                "failed_items": failed,
                "pending_items": pending,
                "average_risk_score": avg_risk,
                "total_confirmed_violations": total_confirmed,
                "critical_audits": critical_audits,
                "created_at": batch.created_at.isoformat() + "Z",
                "completed_at": (batch.completed_at.isoformat() + "Z")
                if batch.completed_at
                else None,
                "job_ids": job_ids,
            }

    def list_batches(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session_scope() as session:
            ids = session.scalars(
                select(BatchJobORM.id).order_by(BatchJobORM.created_at.desc()).limit(limit)
            ).all()
        return [self.get_batch(bid) for bid in ids]

    def create_or_get_submission(
        self,
        raw_input: TranscriptInput,
        normalized: NormalizedTranscript,
        idempotency_key: str | None = None,
        batch_id: str | None = None,
        max_retries: int = 3,
    ) -> tuple[str, str, str | None, bool]:
        """Atomically persist transcript + job, enforcing Invariant 2 and Invariant 5.

        Returns (transcript_id, job_id, existing_audit_id_or_none, created_new).
        """
        cleaned_key = idempotency_key.strip() if idempotency_key else None
        if cleaned_key == "":
            cleaned_key = None

        with self.db.session_scope() as session:
            if cleaned_key is not None:
                existing = session.scalar(
                    select(TranscriptORM).where(TranscriptORM.idempotency_key == cleaned_key)
                )
                if existing is not None:
                    return self._resolve_existing_idempotent(
                        session, existing, normalized.payload_hash
                    )

            transcript_id = f"trn-{uuid.uuid4()}"
            job_id = f"job-{uuid.uuid4()}"
            trn_row = TranscriptORM(
                id=transcript_id,
                external_call_id=normalized.external_call_id,
                idempotency_key=cleaned_key,
                payload_hash=normalized.payload_hash,
                transcript_hash=normalized.transcript_hash,
                industry=normalized.industry.value,
                channel=normalized.channel,
                language=normalized.language,
                raw_payload_json=raw_input.model_dump_json(),
                normalized_payload_json=normalized.model_dump_json(),
                created_at=utcnow(),
            )
            job_row = AuditJobORM(
                id=job_id,
                transcript_id=transcript_id,
                batch_id=batch_id,
                status=JobStatus.PENDING.value,
                attempt_count=0,
                max_retries=max_retries,
                created_at=utcnow(),
            )
            try:
                session.add(trn_row)
                session.flush()
                session.add(job_row)
                session.add(
                    AuditEventORM(
                        entity_type="job",
                        entity_id=job_id,
                        event_type="JOB_ACCEPTED",
                        details_json=json.dumps(
                            {
                                "transcript_id": transcript_id,
                                "idempotency_key": cleaned_key,
                                "batch_id": batch_id,
                            }
                        ),
                    )
                )
                session.flush()
                return transcript_id, job_id, None, True
            except IntegrityError:
                session.rollback()
                if cleaned_key is None:
                    raise
                existing = session.scalar(
                    select(TranscriptORM).where(TranscriptORM.idempotency_key == cleaned_key)
                )
                if existing is None:
                    raise
                return self._resolve_existing_idempotent(session, existing, normalized.payload_hash)

    def _resolve_existing_idempotent(
        self,
        session: Session,
        existing: TranscriptORM,
        incoming_payload_hash: str,
    ) -> tuple[str, str, str | None, bool]:
        if existing.payload_hash != incoming_payload_hash:
            raise IdempotencyConflictError(
                "Idempotency key already exists with a different transcript payload.",
                details={
                    "existing_transcript_id": existing.id,
                    "existing_payload_hash": existing.payload_hash,
                    "incoming_payload_hash": incoming_payload_hash,
                },
            )
        job = session.scalar(select(AuditJobORM).where(AuditJobORM.transcript_id == existing.id))
        audit = session.scalar(
            select(AuditRecordORM).where(AuditRecordORM.transcript_id == existing.id)
        )
        return existing.id, (job.id if job else ""), (audit.id if audit else None), False

    def acquire_job_lease(
        self, job_id: str, worker_id: str, lease_seconds: int = 30
    ) -> tuple[str, NormalizedTranscript] | None:
        """Atomically claim a PENDING/FAILED or expired PROCESSING job (Invariant 7)."""
        now = utcnow()
        lease_exp = now + timedelta(seconds=lease_seconds)
        with self.db.session_scope() as session:
            stmt = (
                update(AuditJobORM)
                .where(
                    AuditJobORM.id == job_id,
                    (
                        AuditJobORM.status.in_([JobStatus.PENDING.value, JobStatus.FAILED.value])
                        | (
                            (AuditJobORM.status == JobStatus.PROCESSING.value)
                            & (AuditJobORM.lease_expires_at < now)
                        )
                    ),
                )
                .values(
                    status=JobStatus.PROCESSING.value,
                    lease_owner=worker_id,
                    lease_expires_at=lease_exp,
                    attempt_count=AuditJobORM.attempt_count + 1,
                    started_at=func.coalesce(AuditJobORM.started_at, now),
                )
            )
            res = session.execute(stmt)
            if res.rowcount != 1:
                return None

            job = session.get(AuditJobORM, job_id)
            assert job is not None
            trn = session.get(TranscriptORM, job.transcript_id)
            assert trn is not None
            normalized = NormalizedTranscript.model_validate_json(trn.normalized_payload_json)
            return trn.id, normalized

    def save_audit_completion(
        self,
        job_id: str,
        transcript_id: str,
        evaluation: EvaluationOutput,
        processing_ms: float,
    ) -> tuple[str, bool]:
        """Atomically persist AuditRecord + AuditFindings and mark job COMPLETED.

        Returns (audit_id, created_new) so stale duplicate workers never double-count metrics
        or regress a COMPLETED job on IntegrityError.
        """
        now = utcnow()
        with self.db.session_scope() as session:
            existing_audit = session.scalar(
                select(AuditRecordORM).where(AuditRecordORM.transcript_id == transcript_id)
            )
            if existing_audit is not None:
                session.execute(
                    update(AuditJobORM)
                    .where(
                        AuditJobORM.id == job_id,
                        AuditJobORM.status != JobStatus.COMPLETED.value,
                    )
                    .values(
                        status=JobStatus.COMPLETED.value,
                        lease_owner=None,
                        lease_expires_at=None,
                        completed_at=now,
                    )
                )
                return existing_audit.id, False

            audit_id = f"aud-{uuid.uuid4()}"
            trn = session.get(TranscriptORM, transcript_id)
            assert trn is not None

            record = AuditRecordORM(
                id=audit_id,
                job_id=job_id,
                transcript_id=transcript_id,
                industry=trn.industry,
                policy_snapshot_hash=evaluation.policy_snapshot_hash,
                engine_version=evaluation.engine_version,
                risk_score=evaluation.risk_score,
                risk_tier=evaluation.risk_tier.value,
                compliance_passed=evaluation.compliance_passed,
                confirmed_count=evaluation.confirmed_count,
                potential_count=evaluation.potential_count,
                false_positive_count=evaluation.false_positive_count,
                inconclusive_count=evaluation.inconclusive_count,
                evaluated_policies_json=json.dumps(evaluation.evaluated_policies),
                score_breakdown_json=evaluation.score_breakdown.model_dump_json(),
                llm_advisory_json=json.dumps(evaluation.llm_advisory_notes),
                input_hash=evaluation.input_hash,
                result_hash=evaluation.result_hash,
                processing_ms=round(processing_ms, 3),
                created_at=now,
            )
            session.add(record)

            for f in evaluation.findings:
                session.add(
                    AuditFindingORM(
                        id=f"afn-{uuid.uuid4()}",
                        audit_id=audit_id,
                        finding_id=f.finding_id,
                        policy_id=f.policy_id,
                        policy_version=f.policy_version,
                        category=f.category,
                        severity=f.severity.value,
                        status=f.status.value,
                        confidence=f.confidence,
                        turn_index=f.evidence.turn_index,
                        speaker=f.evidence.speaker.value,
                        evidence_excerpt=f.evidence.excerpt,
                        evidence_json=f.evidence.model_dump_json(),
                        remediation=f.remediation,
                        created_at=now,
                    )
                )

            job = session.get(AuditJobORM, job_id)
            if job is not None:
                job.status = JobStatus.COMPLETED.value
                job.lease_owner = None
                job.lease_expires_at = None
                job.completed_at = now
                if job.batch_id:
                    session.execute(
                        update(BatchJobORM)
                        .where(BatchJobORM.id == job.batch_id)
                        .values(completed_items=BatchJobORM.completed_items + 1)
                    )

            session.add(
                AuditEventORM(
                    entity_type="audit",
                    entity_id=audit_id,
                    event_type="AUDIT_COMPLETED",
                    details_json=json.dumps(
                        {
                            "job_id": job_id,
                            "risk_score": evaluation.risk_score,
                            "risk_tier": evaluation.risk_tier.value,
                            "confirmed_count": evaluation.confirmed_count,
                            "result_hash": evaluation.result_hash,
                        }
                    ),
                )
            )
            try:
                session.flush()
                return audit_id, True
            except IntegrityError:
                session.rollback()
                winner = session.scalar(
                    select(AuditRecordORM).where(AuditRecordORM.transcript_id == transcript_id)
                )
                if winner is None:
                    raise
                session.execute(
                    update(AuditJobORM)
                    .where(
                        AuditJobORM.id == job_id,
                        AuditJobORM.status != JobStatus.COMPLETED.value,
                    )
                    .values(
                        status=JobStatus.COMPLETED.value,
                        lease_owner=None,
                        lease_expires_at=None,
                        completed_at=now,
                    )
                )
                return winner.id, False

    def mark_job_failed(self, job_id: str, error_message: str) -> str:
        """Transition a failed job to FAILED (retryable) or DEAD_LETTER (Invariant 6 & 12)."""
        now = utcnow()
        with self.db.session_scope() as session:
            job = session.get(AuditJobORM, job_id)
            if job is None:
                raise AuditNotFoundError(f"Job '{job_id}' not found.")
            if job.status == JobStatus.COMPLETED.value:
                return job.status
            new_status = (
                JobStatus.DEAD_LETTER.value
                if job.attempt_count >= job.max_retries
                else JobStatus.FAILED.value
            )
            job.status = new_status
            job.last_error = error_message[:2000]
            job.lease_owner = None
            job.lease_expires_at = None
            if new_status == JobStatus.DEAD_LETTER.value:
                job.completed_at = now
                if job.batch_id:
                    session.execute(
                        update(BatchJobORM)
                        .where(BatchJobORM.id == job.batch_id)
                        .values(failed_items=BatchJobORM.failed_items + 1)
                    )

            session.add(
                AuditEventORM(
                    entity_type="job",
                    entity_id=job_id,
                    event_type=f"JOB_{new_status}",
                    details_json=json.dumps(
                        {
                            "attempt_count": job.attempt_count,
                            "max_retries": job.max_retries,
                            "error": error_message[:500],
                        }
                    ),
                )
            )
            return new_status

    def recover_stale_jobs(self) -> list[str]:
        """Reclaim PENDING, FAILED, or lease-expired PROCESSING jobs for recovery (Invariant 6)."""
        now = utcnow()
        requeue_ids: list[str] = []
        with self.db.session_scope() as session:
            expired_processing = session.scalars(
                select(AuditJobORM).where(
                    AuditJobORM.status == JobStatus.PROCESSING.value,
                    AuditJobORM.lease_expires_at < now,
                )
            ).all()
            for job in expired_processing:
                if job.attempt_count >= job.max_retries:
                    job.status = JobStatus.DEAD_LETTER.value
                    job.last_error = "Worker lease expired after max retries."
                    job.lease_owner = None
                    job.lease_expires_at = None
                    job.completed_at = now
                    if job.batch_id:
                        session.execute(
                            update(BatchJobORM)
                            .where(BatchJobORM.id == job.batch_id)
                            .values(failed_items=BatchJobORM.failed_items + 1)
                        )
                    session.add(
                        AuditEventORM(
                            entity_type="job",
                            entity_id=job.id,
                            event_type="JOB_DEAD_LETTER",
                            details_json=json.dumps({"reason": "lease_expired"}),
                        )
                    )
                else:
                    job.status = JobStatus.FAILED.value
                    job.last_error = "Worker lease expired; recovered for retry."
                    job.lease_owner = None
                    job.lease_expires_at = None
                    requeue_ids.append(job.id)
                    session.add(
                        AuditEventORM(
                            entity_type="job",
                            entity_id=job.id,
                            event_type="JOB_RECOVERED",
                            details_json=json.dumps({"attempt_count": job.attempt_count}),
                        )
                    )

            pending_or_retry = session.scalars(
                select(AuditJobORM.id).where(
                    AuditJobORM.status.in_([JobStatus.PENDING.value, JobStatus.FAILED.value])
                )
            ).all()
            for jid in pending_or_retry:
                if jid not in requeue_ids:
                    requeue_ids.append(jid)
        return requeue_ids

    def retry_job(self, job_id: str) -> str:
        """Manually reset a FAILED or DEAD_LETTER job back to PENDING (Invariant 12)."""
        with self.db.session_scope() as session:
            job = session.get(AuditJobORM, job_id)
            if job is None:
                raise AuditNotFoundError(f"Job '{job_id}' not found.")
            if job.status not in {JobStatus.FAILED.value, JobStatus.DEAD_LETTER.value}:
                raise InvalidStateTransitionError(
                    f"Cannot retry job in status '{job.status}'.",
                    details={"job_id": job_id, "status": job.status},
                )
            job.status = JobStatus.PENDING.value
            job.attempt_count = 0
            job.last_error = None
            job.completed_at = None
            session.add(
                AuditEventORM(
                    entity_type="job",
                    entity_id=job_id,
                    event_type="JOB_MANUAL_RETRY",
                    details_json="{}",
                )
            )
            return job.id

    def get_job_status(self, job_id: str) -> dict[str, Any]:
        with self.db.session_scope() as session:
            job = session.get(AuditJobORM, job_id)
            if job is None:
                raise AuditNotFoundError(f"Job '{job_id}' not found.")
            audit = session.scalar(select(AuditRecordORM).where(AuditRecordORM.job_id == job_id))
            return {
                "job_id": job.id,
                "transcript_id": job.transcript_id,
                "batch_id": job.batch_id,
                "status": job.status,
                "attempt_count": job.attempt_count,
                "max_retries": job.max_retries,
                "last_error": job.last_error,
                "audit_id": audit.id if audit else None,
                "created_at": job.created_at.isoformat() + "Z",
                "started_at": (job.started_at.isoformat() + "Z") if job.started_at else None,
                "completed_at": (job.completed_at.isoformat() + "Z") if job.completed_at else None,
            }

    def get_audit_report(self, audit_id: str) -> dict[str, Any]:
        with self.db.session_scope() as session:
            audit = session.scalar(
                select(AuditRecordORM)
                .options(selectinload(AuditRecordORM.findings))
                .where(AuditRecordORM.id == audit_id)
            )
            if audit is None:
                raise AuditNotFoundError(f"Audit '{audit_id}' not found.")
            trn = session.get(TranscriptORM, audit.transcript_id)
            events = session.scalars(
                select(AuditEventORM)
                .where(AuditEventORM.entity_id.in_([audit.id, audit.job_id]))
                .order_by(AuditEventORM.id.asc())
            ).all()
            return self._serialize_audit_detail(audit, trn, list(events))

    def list_audits(
        self,
        severity: str | None = None,
        risk_tier: str | None = None,
        industry: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self.db.session_scope() as session:
            stmt = select(AuditRecordORM).options(selectinload(AuditRecordORM.findings))
            if risk_tier:
                stmt = stmt.where(AuditRecordORM.risk_tier == risk_tier.upper())
            if industry:
                stmt = stmt.where(AuditRecordORM.industry == industry.lower())
            if search:
                q = f"%{search.strip()}%"
                stmt = stmt.where(
                    (AuditRecordORM.id.ilike(q))
                    | (AuditRecordORM.transcript_id.ilike(q))
                    | (AuditRecordORM.job_id.ilike(q))
                )
            if severity:
                sev_upper = severity.upper()
                subq = select(AuditFindingORM.audit_id).where(
                    AuditFindingORM.severity == sev_upper,
                    AuditFindingORM.status == "CONFIRMED",
                )
                stmt = stmt.where(AuditRecordORM.id.in_(subq))

            rows = session.scalars(
                stmt.order_by(AuditRecordORM.created_at.desc()).offset(offset).limit(limit)
            ).all()
            count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
            total = session.scalar(count_stmt) or 0

            trn_ids = [a.transcript_id for a in rows]
            trn_map: dict[str, TranscriptORM] = {}
            if trn_ids:
                trns = session.scalars(
                    select(TranscriptORM).where(TranscriptORM.id.in_(trn_ids))
                ).all()
                trn_map = {t.id: t for t in trns}

            items = []
            for a in rows:
                trn = trn_map.get(a.transcript_id)
                items.append(
                    {
                        "audit_id": a.id,
                        "job_id": a.job_id,
                        "transcript_id": a.transcript_id,
                        "external_call_id": trn.external_call_id if trn else None,
                        "industry": a.industry,
                        "risk_score": a.risk_score,
                        "risk_tier": a.risk_tier,
                        "compliance_passed": a.compliance_passed,
                        "confirmed_count": a.confirmed_count,
                        "potential_count": a.potential_count,
                        "false_positive_count": a.false_positive_count,
                        "inconclusive_count": a.inconclusive_count,
                        "processing_ms": a.processing_ms,
                        "result_hash": a.result_hash,
                        "created_at": a.created_at.isoformat() + "Z",
                    }
                )
            return {"items": items, "total": total, "limit": limit, "offset": offset}

    def list_failed_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.session_scope() as session:
            rows = session.scalars(
                select(AuditJobORM)
                .where(
                    AuditJobORM.status.in_([JobStatus.FAILED.value, JobStatus.DEAD_LETTER.value])
                )
                .order_by(AuditJobORM.created_at.desc())
                .limit(limit)
            ).all()
            return [
                {
                    "job_id": j.id,
                    "transcript_id": j.transcript_id,
                    "status": j.status,
                    "attempt_count": j.attempt_count,
                    "max_retries": j.max_retries,
                    "last_error": j.last_error,
                    "created_at": j.created_at.isoformat() + "Z",
                }
                for j in rows
            ]

    def _serialize_audit_detail(
        self,
        audit: AuditRecordORM,
        trn: TranscriptORM | None,
        events: list[AuditEventORM],
    ) -> dict[str, Any]:
        findings_sorted = sorted(
            audit.findings,
            key=lambda f: (f.policy_id, f.turn_index, f.finding_id),
        )
        return {
            "audit_id": audit.id,
            "job_id": audit.job_id,
            "transcript_id": audit.transcript_id,
            "external_call_id": trn.external_call_id if trn else None,
            "industry": audit.industry,
            "channel": trn.channel if trn else "voice",
            "policy_snapshot_hash": audit.policy_snapshot_hash,
            "engine_version": audit.engine_version,
            "risk_score": audit.risk_score,
            "risk_tier": audit.risk_tier,
            "compliance_passed": audit.compliance_passed,
            "confirmed_count": audit.confirmed_count,
            "potential_count": audit.potential_count,
            "false_positive_count": audit.false_positive_count,
            "inconclusive_count": audit.inconclusive_count,
            "evaluated_policies": json.loads(audit.evaluated_policies_json),
            "score_breakdown": json.loads(audit.score_breakdown_json),
            "llm_advisory_notes": json.loads(audit.llm_advisory_json),
            "input_hash": audit.input_hash,
            "result_hash": audit.result_hash,
            "processing_ms": audit.processing_ms,
            "created_at": audit.created_at.isoformat() + "Z",
            "transcript": json.loads(trn.normalized_payload_json) if trn else None,
            "findings": [
                {
                    "id": f.id,
                    "finding_id": f.finding_id,
                    "policy_id": f.policy_id,
                    "policy_version": f.policy_version,
                    "category": f.category,
                    "severity": f.severity,
                    "status": f.status,
                    "confidence": f.confidence,
                    "evidence": json.loads(f.evidence_json),
                    "remediation": f.remediation,
                }
                for f in findings_sorted
            ],
            "audit_trail": [
                {
                    "id": e.id,
                    "entity_type": e.entity_type,
                    "entity_id": e.entity_id,
                    "event_type": e.event_type,
                    "details": json.loads(e.details_json),
                    "created_at": e.created_at.isoformat() + "Z",
                }
                for e in events
            ],
        }
