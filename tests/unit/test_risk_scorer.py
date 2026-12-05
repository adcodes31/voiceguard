"""Unit tests for DeterministicRiskScorer bounded scoring and tiering."""

from __future__ import annotations

from src.core.models import EvidenceSpan, Finding, FindingStatus, RiskTier, Severity, SpeakerRole
from src.scoring.risk_scorer import DeterministicRiskScorer


def _make_finding(idx: int, severity: Severity, status: FindingStatus) -> Finding:
    return Finding(
        finding_id=f"FND-{idx}",
        policy_id="POL-TEST-001",
        policy_version=1,
        category="test",
        severity=severity,
        status=status,
        confidence=0.9,
        evidence=EvidenceSpan(
            turn_index=0,
            speaker=SpeakerRole.AGENT,
            excerpt="sample excerpt",
            char_start=0,
            char_end=14,
            matched_pattern="test",
            rationale="test rationale",
        ),
        remediation="fix it",
    )


def test_scorer_clamps_to_100_and_ignores_false_positives() -> None:
    scorer = DeterministicRiskScorer()
    findings = [
        _make_finding(1, Severity.CRITICAL, FindingStatus.CONFIRMED),
        _make_finding(2, Severity.CRITICAL, FindingStatus.CONFIRMED),
        _make_finding(3, Severity.HIGH, FindingStatus.CONFIRMED),
        _make_finding(4, Severity.HIGH, FindingStatus.FALSE_POSITIVE),
    ]
    score, tier, passed, breakdown = scorer.score(findings)
    assert score == 100.0
    assert breakdown.raw_total == 105.0
    assert breakdown.false_positive_suppressed == 1
    assert tier == RiskTier.CRITICAL
    assert passed is False


def test_scorer_zero_when_only_false_positives() -> None:
    scorer = DeterministicRiskScorer()
    findings = [_make_finding(1, Severity.CRITICAL, FindingStatus.FALSE_POSITIVE)]
    score, tier, passed, breakdown = scorer.score(findings)
    assert score == 0.0
    assert tier == RiskTier.LOW
    assert passed is True
    assert breakdown.false_positive_suppressed == 1
