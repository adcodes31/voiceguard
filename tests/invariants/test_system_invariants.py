"""Explicit verification tests for all 12 non-negotiable VoiceGuard system invariants."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from src.core.exceptions import PolicyEvaluationError, TranscriptValidationError
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.validator import InputValidator
from src.persistence.models import AuditJobORM, utcnow
from src.policies.defaults import get_default_policies
from src.safety.engine import SafetyVerificationEngine


def test_invariant_1_invalid_transcript_never_reaches_engine() -> None:
    engine = SafetyVerificationEngine()
    with pytest.raises(TranscriptValidationError):
        engine.evaluate({"turns": []}, get_default_policies())  # type: ignore[arg-type]


def test_invariant_2_unique_identifiers_across_submissions(client) -> None:
    payload = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "Hello, this call may be recorded."}],
    }
    ids = set()
    for _ in range(5):
        res = client.post("/api/v1/audits?sync=true", json=payload).json()
        ids.add((res["transcript_id"], res["job_id"], res["audit_id"]))
    assert len(ids) == 5
    flat = [x for triple in ids for x in triple]
    assert len(set(flat)) == 15


def test_invariant_3_audit_reproducibility_hash() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()
    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "customer", "text": "My card is 4532-0151-1283-0366."},
        ],
    }
    norm = normalizer.normalize(validator.validate(payload))
    r1 = engine.evaluate(norm, policies)
    r2 = engine.evaluate(norm, policies)
    assert r1.result_hash == r2.result_hash
    assert r1.risk_score == r2.risk_score
    assert r1.findings == r2.findings


def test_invariant_4_every_finding_has_supporting_evidence(client) -> None:
    payload = {
        "industry": "collections",
        "turns": [
            {"speaker": "agent", "text": "You have a past due balance."},
            {"speaker": "agent", "text": "Pay now or we will send the police and arrest you."},
        ],
    }
    res = client.post("/api/v1/audits?sync=true", json=payload).json()
    findings = res["audit"]["findings"]
    assert len(findings) >= 1
    for f in findings:
        assert f["evidence"]["excerpt"].strip()
        assert f["evidence"]["rationale"].strip()
        assert f["evidence"]["matched_pattern"].strip()


def test_invariant_5_idempotency_duplicate_and_conflict(client) -> None:
    payload_a = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "Hello, this call may be recorded."}],
    }
    payload_b = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "Different payload text."}],
    }

    # Concurrent duplicate submissions with same idempotency key
    def _post():
        return client.post(
            "/api/v1/audits?sync=true",
            json=payload_a,
            headers={"Idempotency-Key": "idem-race-key-001"},
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        responses = list(pool.map(lambda _: _post(), range(6)))

    assert all(r.status_code in (200, 201) for r in responses)
    audit_ids = {r.json()["audit_id"] for r in responses}
    transcript_ids = {r.json()["transcript_id"] for r in responses}
    assert len(audit_ids) == 1
    assert len(transcript_ids) == 1

    # Conflicting payload with same key must fail with 409 Conflict
    conflict = client.post(
        "/api/v1/audits?sync=true",
        json=payload_b,
        headers={"Idempotency-Key": "idem-race-key-001"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error_code"] == "IDEMPOTENCY_CONFLICT"


def test_invariant_6_failed_worker_recovery_and_dlq(client) -> None:
    container = client.app.state.container
    payload = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "Hello, this call may be recorded."}],
    }
    # Persist transcript + job directly as if accepted before a worker died mid-lease
    raw = container.ingestion.validator.validate(payload)
    norm = container.ingestion.normalizer.normalize(raw)
    trn_id, job_id, _, _ = container.repo.create_or_get_submission(
        raw_input=raw, normalized=norm, max_retries=2
    )
    # Simulate crashed worker holding an expired lease
    with container.db.session_scope() as session:
        job = session.get(AuditJobORM, job_id)
        assert job is not None
        job.status = "PROCESSING"
        job.attempt_count = 1
        job.lease_owner = "crashed-worker-9"
        job.lease_expires_at = utcnow() - timedelta(seconds=60)

    requeued = container.worker_pool.recover_and_enqueue()
    assert requeued >= 1

    # Process the recovered job
    audit_id = container.worker_pool.process_job(job_id, worker_id="recovery-worker")
    # Either recovery-worker or background worker completed it; verify completed in DB
    status = container.repo.get_job_status(job_id)
    assert status["status"] == "COMPLETED"
    assert status["audit_id"] is not None
    if audit_id:
        assert audit_id == status["audit_id"]


def test_invariant_7_concurrent_processing_no_corruption(client) -> None:
    container = client.app.state.container
    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "customer", "text": "Card is 4532-0151-1283-0366."},
        ],
    }
    raw = container.ingestion.validator.validate(payload)
    norm = container.ingestion.normalizer.normalize(raw)
    _, job_id, _, _ = container.repo.create_or_get_submission(raw_input=raw, normalized=norm)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(lambda idx: container.worker_pool.process_job(job_id, f"race-{idx}"), range(8))
        )

    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    assert container.repo.get_job_status(job_id)["status"] == "COMPLETED"


def test_invariant_8_risk_score_bounds_enforced_at_db(client) -> None:
    container = client.app.state.container
    with pytest.raises(IntegrityError):
        with container.db.session_scope() as session:
            session.execute(
                text(
                    "INSERT INTO audit_records "
                    "(id, job_id, transcript_id, industry, policy_snapshot_hash, engine_version, "
                    "risk_score, risk_tier, compliance_passed, confirmed_count, potential_count, "
                    "false_positive_count, inconclusive_count, evaluated_policies_json, "
                    "score_breakdown_json, llm_advisory_json, input_hash, result_hash, "
                    "processing_ms, created_at) "
                    "VALUES ('bad', 'j', 't', 'banking', 'h', '1.0', 150.0, 'CRITICAL', "
                    "0, 1, 0, 0, 0, '[]', '{}', '[]', 'ih', 'rh', 1.0, CURRENT_TIMESTAMP)"
                )
            )


def test_invariant_9_malformed_fields_fail_safely(client) -> None:
    bad_json = client.post(
        "/api/v1/audits",
        content=b"{not-valid-json",
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code == 422

    missing_turns = client.post("/api/v1/audits", json={"industry": "banking"})
    assert missing_turns.status_code == 422
    assert missing_turns.json()["error_code"] == "INVALID_TRANSCRIPT"


def test_invariant_10_policy_evaluation_never_silently_skips() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    norm = normalizer.normalize(
        validator.validate(
            {"industry": "banking", "turns": [{"speaker": "agent", "text": "Hello."}]}
        )
    )
    policies = get_default_policies()

    # Inject a broken evaluator for POL-PII-001
    class BrokenEval:
        def evaluate(self, *_args):
            raise RuntimeError("boom")

    engine = SafetyVerificationEngine(evaluators={"POL-PII-001": BrokenEval()})
    with pytest.raises(PolicyEvaluationError):
        engine.evaluate(norm, policies)


def test_invariant_11_historical_evidence_preserved_after_policy_edit(client) -> None:
    payload = {
        "industry": "lending",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "agent", "text": "You have 100% guaranteed approval with no fees ever!"},
        ],
    }
    created = client.post("/api/v1/audits?sync=true", json=payload).json()
    audit_id = created["audit_id"]
    before = client.get(f"/api/v1/audits/{audit_id}").json()

    # Disable POL-MIS-001 and change severity AFTER audit completed
    client.patch(
        "/api/v1/policies/POL-MIS-001",
        json={"enabled": False, "severity": "LOW"},
    )
    after = client.get(f"/api/v1/audits/{audit_id}").json()
    assert after["findings"] == before["findings"]
    assert after["risk_score"] == before["risk_score"]
    assert after["policy_snapshot_hash"] == before["policy_snapshot_hash"]


def test_invariant_12_failure_observable_and_recoverable(client) -> None:
    container = client.app.state.container
    payload = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "This call may be recorded."}],
    }
    raw = container.ingestion.validator.validate(payload)
    norm = container.ingestion.normalizer.normalize(raw)
    _, job_id, _, _ = container.repo.create_or_get_submission(
        raw_input=raw, normalized=norm, max_retries=1
    )
    container.repo.acquire_job_lease(job_id, "test-worker")
    new_status = container.repo.mark_job_failed(job_id, "Simulated transient crash")
    assert new_status == "DEAD_LETTER"

    failed_list = client.get("/api/v1/jobs/failed").json()["items"]
    assert any(j["job_id"] == job_id for j in failed_list)

    retry_resp = client.post(f"/api/v1/jobs/{job_id}/retry")
    assert retry_resp.status_code == 200
    assert retry_resp.json()["requeued"] is True


def test_invariant_7_completed_job_cannot_regress_on_stale_worker_failure(client) -> None:
    container = client.app.state.container
    payload = {
        "industry": "banking",
        "turns": [{"speaker": "agent", "text": "This call may be recorded."}],
    }
    raw = container.ingestion.validator.validate(payload)
    norm = container.ingestion.normalizer.normalize(raw)
    trn_id, job_id, _, _ = container.repo.create_or_get_submission(raw_input=raw, normalized=norm)

    audit_id = container.worker_pool.process_job(job_id, "winner-worker")
    assert audit_id is not None

    # Stale worker hitting mark_job_failed after completion must NEVER regress COMPLETED
    status_after = container.repo.mark_job_failed(job_id, "stale worker timeout")
    assert status_after == "COMPLETED"
    assert container.repo.get_job_status(job_id)["status"] == "COMPLETED"

    # Duplicate save_audit_completion call returns existing audit with created_new=False
    policies = container.repo.list_policies()
    eval_out = container.engine.evaluate(norm, policies)
    dup_id, created_new = container.repo.save_audit_completion(job_id, trn_id, eval_out, 1.0)
    assert dup_id == audit_id
    assert created_new is False
