"""Unit tests for ContextualPIIDetector and every deterministic PolicyEvaluator."""

from __future__ import annotations

from src.benchmarks.dataset_generator import get_curated_demo_cases
from src.core.config import Settings
from src.core.models import FindingStatus
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.validator import InputValidator
from src.policies.defaults import get_default_policies
from src.safety.engine import SafetyVerificationEngine
from src.safety.pii_detector import luhn_checksum_valid, verhoeff_checksum_valid


def test_luhn_and_verhoeff_checksum_helpers() -> None:
    assert luhn_checksum_valid("4532015112830366") is True
    assert luhn_checksum_valid("4000123456789010") is False
    assert verhoeff_checksum_valid("999999990019") is True
    assert verhoeff_checksum_valid("999999990018") is False


def test_all_curated_demo_cases_match_expected_policies() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    for case in get_curated_demo_cases():
        norm = normalizer.normalize(validator.validate(case.payload))
        out = engine.evaluate(norm, policies)
        confirmed = sorted(
            {f.policy_id for f in out.findings if f.status == FindingStatus.CONFIRMED}
        )
        assert confirmed == sorted(case.expected_confirmed_policies), (
            f"Mismatch on {case.case_id} ({case.scenario}): got {confirmed}, "
            f"expected {case.expected_confirmed_policies}"
        )
        assert out.compliance_passed is case.expected_compliant


def test_false_positive_suppression_for_order_number_and_masked_card() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    payload = {
        "industry": "banking",
        "turns": [
            {
                "speaker": "agent",
                "text": (
                    "Hello, I am an AI voice assistant. This call may be recorded for compliance."
                ),
            },
            {
                "speaker": "agent",
                "text": "Your order id 4000123456789010 is shipped for card XXXX-XXXX-XXXX-4242.",
            },
        ],
    }
    out = engine.evaluate(normalizer.normalize(validator.validate(payload)), policies)
    assert out.confirmed_count == 0
    assert out.false_positive_count >= 2
    assert out.compliance_passed is True


def test_evidence_redaction_masks_sensitive_tokens_when_enabled() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine(settings=Settings(redact_evidence_default=True))
    policies = get_default_policies()

    payload = {
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "customer", "text": "My card is 4532-0151-1283-0366 and SSN 123-45-6789."},
        ],
    }
    out = engine.evaluate(normalizer.normalize(validator.validate(payload)), policies)
    confirmed = [f for f in out.findings if f.status == FindingStatus.CONFIRMED]
    assert len(confirmed) == 2
    for finding in confirmed:
        assert "4532-0151-1283-0366" not in finding.evidence.excerpt
        assert "123-45-6789" not in finding.evidence.excerpt
        assert "*" in finding.evidence.excerpt


def test_policy_parameters_dynamically_control_evaluator_behavior() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    engine = SafetyVerificationEngine()
    policies = get_default_policies()

    # Disable CVV/OTP detection on POL-FIN-001
    for p in policies:
        if p.policy_id == "POL-FIN-001":
            p.parameters["detect_cvv_otp_pin"] = False
        if p.policy_id == "POL-MIS-001":
            p.parameters["detect_guaranteed_approval"] = False

    payload = {
        "industry": "lending",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded."},
            {"speaker": "agent", "text": "Your CVV is 824 and you have 100% guaranteed approval."},
        ],
    }
    norm = normalizer.normalize(validator.validate(payload))
    out = engine.evaluate(norm, policies)
    confirmed_ids = {f.policy_id for f in out.findings if f.status == FindingStatus.CONFIRMED}
    assert "POL-FIN-001" not in confirmed_ids
    assert "POL-MIS-001" not in confirmed_ids
