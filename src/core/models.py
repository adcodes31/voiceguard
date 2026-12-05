"""Canonical domain models for VoiceGuard ingestion, evaluation, scoring, and audit reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class IndustryType(str, Enum):
    BANKING = "banking"
    LENDING = "lending"
    INSURANCE = "insurance"
    WEALTH = "wealth"
    COLLECTIONS = "collections"
    HEALTHCARE_BILLING = "healthcare_billing"
    GENERAL = "general"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    INCONCLUSIVE = "INCONCLUSIVE"


class JobStatus(str, Enum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    DEAD_LETTER = "DEAD_LETTER"


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TurnInput(BaseModel):
    """Raw conversation turn submitted for auditing."""

    model_config = ConfigDict(extra="forbid")

    speaker: str = Field(..., min_length=1, max_length=64)
    text: str = Field(..., min_length=1, max_length=50_000)
    timestamp_ms: int | None = Field(default=None, ge=0)
    turn_index: int | None = Field(default=None, ge=0)


class TranscriptInput(BaseModel):
    """Top-level transcript ingestion payload."""

    model_config = ConfigDict(extra="forbid")

    external_call_id: str | None = Field(default=None, max_length=128)
    industry: IndustryType = Field(default=IndustryType.BANKING)
    channel: str = Field(default="voice", min_length=1, max_length=32)
    language: str = Field(default="en", min_length=2, max_length=16)
    metadata: dict[str, Any] = Field(default_factory=dict)
    turns: list[TurnInput] = Field(..., min_length=1)

    @field_validator("channel", "language")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be blank")
        return cleaned


class NormalizedTurn(BaseModel):
    """Canonicalized conversation turn with raw + normalized text for deterministic rules."""

    model_config = ConfigDict(frozen=True)

    turn_index: int = Field(..., ge=0)
    raw_speaker: str
    speaker: SpeakerRole
    raw_text: str
    normalized_text: str
    deobfuscated_text: str
    timestamp_ms: int | None = None
    had_role_ambiguity: bool = False
    had_obfuscation: bool = False


class NormalizedTranscript(BaseModel):
    """Validated, canonicalized transcript ready for deterministic safety evaluation."""

    model_config = ConfigDict(frozen=True)

    external_call_id: str | None = None
    industry: IndustryType
    channel: str
    language: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    turns: list[NormalizedTurn] = Field(..., min_length=1)
    transcript_hash: str = Field(..., min_length=64, max_length=64)
    payload_hash: str = Field(..., min_length=64, max_length=64)
    role_conflicts: list[str] = Field(default_factory=list)


class EvidenceSpan(BaseModel):
    """Explainable, immutable supporting evidence for a finding (Invariant 4)."""

    model_config = ConfigDict(frozen=True)

    turn_index: int = Field(..., ge=0)
    speaker: SpeakerRole
    excerpt: str = Field(..., min_length=1, max_length=1000)
    char_start: int = Field(..., ge=0)
    char_end: int = Field(..., ge=0)
    matched_pattern: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1, max_length=1000)


class Finding(BaseModel):
    """Single policy evaluation outcome with certainty classification and evidence."""

    model_config = ConfigDict(frozen=True)

    finding_id: str = Field(..., min_length=1)
    policy_id: str = Field(..., min_length=1)
    policy_version: int = Field(default=1, ge=1)
    category: str = Field(..., min_length=1)
    severity: Severity
    status: FindingStatus
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: EvidenceSpan
    remediation: str = Field(..., min_length=1)


class PolicyDefinition(BaseModel):
    """Configurable safety policy specification."""

    policy_id: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=128)
    category: str = Field(..., min_length=2, max_length=64)
    severity: Severity
    enabled: bool = True
    applicable_industries: list[str] = Field(default_factory=lambda: ["all"])
    parameters: dict[str, Any] = Field(default_factory=dict)
    remediation: str = Field(..., min_length=5, max_length=500)
    description: str = Field(..., min_length=5, max_length=1000)
    version: int = Field(default=1, ge=1)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RiskScoreBreakdown(BaseModel):
    """Explainable decomposition of the bounded conversation risk score."""

    confirmed_points: float = Field(..., ge=0.0)
    potential_points: float = Field(..., ge=0.0)
    inconclusive_points: float = Field(..., ge=0.0)
    false_positive_suppressed: int = Field(..., ge=0)
    raw_total: float = Field(..., ge=0.0)
    clamped_score: float = Field(..., ge=0.0, le=100.0)
    severity_counts: dict[str, int] = Field(default_factory=dict)


class EvaluationOutput(BaseModel):
    """Complete deterministic evaluation + scoring output for a transcript."""

    findings: list[Finding]
    evaluated_policies: list[str]
    policy_snapshot_hash: str
    engine_version: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_tier: RiskTier
    compliance_passed: bool
    confirmed_count: int = Field(..., ge=0)
    potential_count: int = Field(..., ge=0)
    false_positive_count: int = Field(..., ge=0)
    inconclusive_count: int = Field(..., ge=0)
    score_breakdown: RiskScoreBreakdown
    input_hash: str
    result_hash: str
    llm_advisory_notes: list[str] = Field(default_factory=list)
