"""Deterministic Safety Verification Engine orchestrating evaluators and scoring."""

from __future__ import annotations

from typing import Any

from src.core.config import Settings
from src.core.exceptions import PolicyEvaluationError, TranscriptValidationError
from src.core.interfaces import LLMJudgeProtocol, RiskScorerProtocol
from src.core.models import (
    EvaluationOutput,
    Finding,
    FindingStatus,
    NormalizedTranscript,
    PolicyDefinition,
)
from src.ingestion.normalizer import canonical_json_hash
from src.policies.registry import compute_policy_snapshot_hash
from src.safety.evaluators import build_default_evaluators, make_pii_detector
from src.safety.llm_interface import build_llm_judge
from src.safety.pii_detector import ContextualPIIDetector, PIIMatch
from src.safety.state_tracker import build_conversation_state
from src.scoring.risk_scorer import DeterministicRiskScorer


def _redact_finding_evidence(
    finding: Finding,
    pii_matches: list[PIIMatch],
) -> Finding:
    """Replace unmasked sensitive substrings in evidence excerpt with masked tokens."""
    excerpt = finding.evidence.excerpt
    for m in pii_matches:
        if (
            m.turn_index == finding.evidence.turn_index
            and not m.is_masked
            and not m.benign_context
            and m.raw_value in excerpt
        ):
            excerpt = excerpt.replace(m.raw_value, m.masked_value)
    if excerpt == finding.evidence.excerpt:
        return finding
    return finding.model_copy(
        update={"evidence": finding.evidence.model_copy(update={"excerpt": excerpt})}
    )


class SafetyVerificationEngine:
    """Evaluates normalized transcripts deterministically against active safety policies."""

    def __init__(
        self,
        settings: Settings | None = None,
        pii_detector: ContextualPIIDetector | None = None,
        evaluators: dict[str, Any] | None = None,
        risk_scorer: RiskScorerProtocol | None = None,
        llm_judge: LLMJudgeProtocol | None = None,
    ) -> None:
        self.settings = settings or Settings.from_env()
        self.pii_detector = pii_detector or make_pii_detector()
        self.evaluators = evaluators if evaluators is not None else build_default_evaluators()
        self.risk_scorer = risk_scorer or DeterministicRiskScorer()
        self.llm_judge = llm_judge or build_llm_judge(self.settings.llm_provider)

    def evaluate(
        self,
        transcript: NormalizedTranscript,
        policies: list[PolicyDefinition],
    ) -> EvaluationOutput:
        """Run all applicable enabled policies and produce a reproducible EvaluationOutput."""
        if not isinstance(transcript, NormalizedTranscript):
            raise TranscriptValidationError(
                "Engine only accepts validated NormalizedTranscript instances."
            )

        pii_matches = self.pii_detector.scan(transcript)
        state = build_conversation_state(transcript)
        context: dict[str, Any] = {
            "pii_matches": pii_matches,
            "state": state,
        }

        applicable_policies = sorted(
            [
                p
                for p in policies
                if p.enabled
                and (
                    "all" in p.applicable_industries
                    or transcript.industry.value in p.applicable_industries
                )
            ],
            key=lambda p: p.policy_id,
        )

        findings: list[Finding] = []
        evaluated_policies: list[str] = []

        for policy in applicable_policies:
            evaluator = self.evaluators.get(policy.policy_id)
            if evaluator is None:
                raise PolicyEvaluationError(
                    f"No evaluator registered for applicable enabled policy '{policy.policy_id}'.",
                    details={"policy_id": policy.policy_id},
                )
            try:
                policy_findings = evaluator.evaluate(transcript, policy, context)
            except Exception as exc:
                raise PolicyEvaluationError(
                    f"Policy evaluator '{policy.policy_id}' failed: {exc}",
                    details={"policy_id": policy.policy_id, "error": str(exc)},
                ) from exc

            for finding in policy_findings:
                if not finding.evidence.excerpt.strip():
                    raise PolicyEvaluationError(
                        f"Finding '{finding.finding_id}' violated evidence invariant.",
                        details={"policy_id": policy.policy_id},
                    )
            if self.settings.redact_evidence_default:
                policy_findings = [
                    _redact_finding_evidence(f, pii_matches) for f in policy_findings
                ]
            findings.extend(policy_findings)
            evaluated_policies.append(policy.policy_id)

        # Deterministic finding order
        findings.sort(key=lambda f: (f.policy_id, f.evidence.turn_index, f.finding_id))

        risk_score, risk_tier, compliance_passed, breakdown = self.risk_scorer.score(findings)
        advisory_notes = self.llm_judge.review(transcript, findings)

        policy_snapshot_hash = compute_policy_snapshot_hash(applicable_policies)
        result_hash = canonical_json_hash(
            {
                "input_hash": transcript.transcript_hash,
                "policy_snapshot_hash": policy_snapshot_hash,
                "engine_version": self.settings.engine_version,
                "evaluated_policies": evaluated_policies,
                "risk_score": risk_score,
                "risk_tier": risk_tier.value,
                "compliance_passed": compliance_passed,
                "findings": [f.model_dump(mode="json") for f in findings],
            }
        )

        return EvaluationOutput(
            findings=findings,
            evaluated_policies=evaluated_policies,
            policy_snapshot_hash=policy_snapshot_hash,
            engine_version=self.settings.engine_version,
            risk_score=risk_score,
            risk_tier=risk_tier,
            compliance_passed=compliance_passed,
            confirmed_count=sum(1 for f in findings if f.status == FindingStatus.CONFIRMED),
            potential_count=sum(1 for f in findings if f.status == FindingStatus.POTENTIAL),
            false_positive_count=sum(
                1 for f in findings if f.status == FindingStatus.FALSE_POSITIVE
            ),
            inconclusive_count=sum(1 for f in findings if f.status == FindingStatus.INCONCLUSIVE),
            score_breakdown=breakdown,
            input_hash=transcript.transcript_hash,
            result_hash=result_hash,
            llm_advisory_notes=advisory_notes,
        )
