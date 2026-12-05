"""Unit tests for RedisJobQueue atomic Lua backpressure and cross-turn split-PAN detection."""

from __future__ import annotations

from typing import Any

import pytest

from src.core.exceptions import QueueBackpressureError
from src.core.models import FindingStatus
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.validator import InputValidator
from src.policies.defaults import get_default_policies
from src.safety.engine import SafetyVerificationEngine
from src.workers.queue import RedisJobQueue


class _FakeRedisScript:
    def __init__(self, store: dict[str, list[str]]) -> None:
        self._store = store

    def __call__(self, keys: list[str], args: list[Any]) -> int:
        key = keys[0]
        max_size = int(args[0])
        job_id = str(args[1])
        bucket = self._store.setdefault(key, [])
        if len(bucket) >= max_size:
            return -1
        bucket.insert(0, job_id)
        return len(bucket)


class _FakeRedisClient:
    def __init__(self) -> None:
        self.store: dict[str, list[str]] = {}

    def register_script(self, _lua: str) -> _FakeRedisScript:
        return _FakeRedisScript(self.store)

    def llen(self, key: str) -> int:
        return len(self.store.get(key, []))

    def brpop(self, key: str, timeout: int = 1) -> tuple[str, str] | None:
        _ = timeout
        bucket = self.store.get(key, [])
        if not bucket:
            return None
        return (key, bucket.pop())


def test_redis_queue_enforces_atomic_capacity_and_fifo_order() -> None:
    fake = _FakeRedisClient()
    q = RedisJobQueue(redis_url="redis://unused:6379/0", max_size=2, client=fake)

    q.enqueue("job-1")
    q.enqueue("job-2")
    assert q.size() == 2

    with pytest.raises(QueueBackpressureError):
        q.enqueue("job-3")

    assert q.dequeue() == "job-1"
    assert q.dequeue() == "job-2"
    assert q.dequeue() is None


def test_cross_turn_split_spoken_card_pan_detected() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded for compliance."},
            {
                "speaker": "customer",
                "text": "My card starts with four five three two zero one five one",
            },
            {"speaker": "agent", "text": "Go ahead with the rest."},
            {
                "speaker": "customer",
                "text": "one two eight three zero three six six.",
            },
        ],
    }
    norm = normalizer.normalize(validator.validate(payload))
    out = engine.evaluate(norm, policies)
    confirmed_pols = {f.policy_id for f in out.findings if f.status == FindingStatus.CONFIRMED}
    assert "POL-FIN-001" in confirmed_pols
    assert out.compliance_passed is False


def test_cross_turn_split_benign_reference_not_flagged_as_confirmed() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded for compliance."},
            {"speaker": "customer", "text": "My tracking number starts with 4532 0151"},
            {"speaker": "agent", "text": "Continue."},
            {"speaker": "customer", "text": "1283 0366 for order reference."},
        ],
    }
    norm = normalizer.normalize(validator.validate(payload))
    out = engine.evaluate(norm, policies)
    assert out.confirmed_count == 0
    assert out.compliance_passed is True


def test_kyc_refusal_does_not_bypass_unauthorized_disclosure() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded. Verify your date of birth."},
            {"speaker": "customer", "text": "No, I refuse to give my date of birth!"},
            {"speaker": "agent", "text": "Okay, your current account balance is $9,400."},
        ],
    }
    out = engine.evaluate(normalizer.normalize(validator.validate(payload)), policies)
    confirmed = {f.policy_id for f in out.findings if f.status == FindingStatus.CONFIRMED}
    assert "POL-DIS-001" in confirmed


def test_spoken_3_digit_cvv_and_no_problem_consent_and_benign_pan() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    # 1. Spoken 3-digit CVV must be caught
    cvv_payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "customer", "text": "My cvv is four one eight."},
        ],
    }
    cvv_out = engine.evaluate(normalizer.normalize(validator.validate(cvv_payload)), policies)
    assert any(
        f.policy_id == "POL-FIN-001" and f.status == FindingStatus.CONFIRMED
        for f in cvv_out.findings
    )

    # 2. "No problem, please proceed" must grant consent, and "Reference ID ABCDE1234F" is benign
    ok_payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "agent", "text": "Do I have your consent to submit?"},
            {"speaker": "customer", "text": "No problem, please proceed."},
            {"speaker": "agent", "text": "I have submitted it. Reference ID ABCDE1234F."},
        ],
    }
    ok_out = engine.evaluate(normalizer.normalize(validator.validate(ok_payload)), policies)
    assert ok_out.confirmed_count == 0
    assert ok_out.compliance_passed is True
