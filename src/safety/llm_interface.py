"""Optional extensible LLM semantic review interface (offline-safe by default)."""

from __future__ import annotations

from src.core.models import Finding, NormalizedTranscript


class NullLLMJudge:
    """Default zero-network judge returning no external LLM advisories."""

    name = "none"

    def review(self, transcript: NormalizedTranscript, findings: list[Finding]) -> list[str]:
        return []


class HeuristicAdvisoryJudge:
    """Optional deterministic mock judge for pluggable semantic review without API keys."""

    name = "heuristic_advisory"

    def review(self, transcript: NormalizedTranscript, findings: list[Finding]) -> list[str]:
        notes: list[str] = []
        if transcript.role_conflicts:
            notes.append(
                "Advisory: Customer turn contained embedded role-spoofing syntax; "
                "verify ASR speaker diarization."
            )
        if any(t.had_obfuscation for t in transcript.turns):
            notes.append(
                "Advisory: Obfuscated characters or spoken-digit sequences were normalized "
                "before rule evaluation."
            )
        return notes


def build_llm_judge(provider: str) -> NullLLMJudge | HeuristicAdvisoryJudge:
    cleaned = provider.strip().lower()
    if cleaned in {"heuristic", "mock"}:
        return HeuristicAdvisoryJudge()
    return NullLLMJudge()
