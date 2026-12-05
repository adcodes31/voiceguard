"""Abstract interfaces (Protocols) enabling DI and modular component replacement."""

from __future__ import annotations

from typing import Any, Protocol

from src.core.models import (
    EvaluationOutput,
    Finding,
    NormalizedTranscript,
    PolicyDefinition,
    RiskScoreBreakdown,
    RiskTier,
    TranscriptInput,
)


class TranscriptValidatorProtocol(Protocol):
    def validate(self, payload: Any) -> TranscriptInput: ...


class TranscriptNormalizerProtocol(Protocol):
    def normalize(self, transcript: TranscriptInput) -> NormalizedTranscript: ...


class PolicyEvaluatorProtocol(Protocol):
    policy_id: str
    category: str

    def evaluate(
        self,
        transcript: NormalizedTranscript,
        policy: PolicyDefinition,
        context: dict[str, Any],
    ) -> list[Finding]: ...


class LLMJudgeProtocol(Protocol):
    """Optional offline-safe secondary semantic judge interface."""

    name: str

    def review(
        self,
        transcript: NormalizedTranscript,
        findings: list[Finding],
    ) -> list[str]: ...


class RiskScorerProtocol(Protocol):
    def score(
        self, findings: list[Finding]
    ) -> tuple[float, RiskTier, bool, RiskScoreBreakdown]: ...


class SafetyEngineProtocol(Protocol):
    def evaluate(
        self,
        transcript: NormalizedTranscript,
        policies: list[PolicyDefinition],
    ) -> EvaluationOutput: ...


class JobQueueProtocol(Protocol):
    def enqueue(self, job_id: str, timeout: float = 0.5) -> None: ...

    def dequeue(self, timeout: float = 0.5) -> str | None: ...

    def size(self) -> int: ...

    def capacity(self) -> int: ...
