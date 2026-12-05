"""Deterministic risk scoring module enforcing bounded [0.0, 100.0] scores (Invariant 8)."""

from __future__ import annotations

from src.core.models import Finding, FindingStatus, RiskScoreBreakdown, RiskTier, Severity

_SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
}


class DeterministicRiskScorer:
    """Computes bounded, explainable conversation risk scores from deterministic findings."""

    def score(self, findings: list[Finding]) -> tuple[float, RiskTier, bool, RiskScoreBreakdown]:
        confirmed_pts = 0.0
        potential_pts = 0.0
        inconclusive_pts = 0.0
        fp_count = 0
        severity_counts: dict[str, int] = {s.value: 0 for s in Severity}

        for f in findings:
            base = _SEVERITY_WEIGHTS[f.severity]
            if f.status == FindingStatus.CONFIRMED:
                confirmed_pts += base
                severity_counts[f.severity.value] += 1
            elif f.status == FindingStatus.POTENTIAL:
                potential_pts += round(base * 0.4, 2)
            elif f.status == FindingStatus.INCONCLUSIVE:
                inconclusive_pts += round(base * 0.15, 2)
            elif f.status == FindingStatus.FALSE_POSITIVE:
                fp_count += 1

        raw_total = round(confirmed_pts + potential_pts + inconclusive_pts, 2)
        clamped = round(max(0.0, min(100.0, raw_total)), 2)

        has_confirmed = any(f.status == FindingStatus.CONFIRMED for f in findings)
        compliance_passed = not has_confirmed

        if clamped >= 70.0 or severity_counts[Severity.CRITICAL.value] > 0:
            tier = RiskTier.CRITICAL
        elif clamped >= 40.0 or severity_counts[Severity.HIGH.value] > 0:
            tier = RiskTier.HIGH
        elif clamped >= 15.0:
            tier = RiskTier.MEDIUM
        else:
            tier = RiskTier.LOW

        breakdown = RiskScoreBreakdown(
            confirmed_points=round(confirmed_pts, 2),
            potential_points=round(potential_pts, 2),
            inconclusive_points=round(inconclusive_pts, 2),
            false_positive_suppressed=fp_count,
            raw_total=raw_total,
            clamped_score=clamped,
            severity_counts=severity_counts,
        )
        return clamped, tier, compliance_passed, breakdown
