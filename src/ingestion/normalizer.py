"""Deterministic transcript normalization and anti-obfuscation preprocessing."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata

from src.core.models import (
    NormalizedTranscript,
    NormalizedTurn,
    SpeakerRole,
    TranscriptInput,
)
from src.ingestion.validator import ALLOWED_SPEAKER_ALIASES

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_MULTISPACE_RE = re.compile(r"[ \t\r\n]+")
_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_SPOKEN_SEQ_RE = re.compile(
    r"\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,\-]*){4,}",
    re.IGNORECASE,
)
_SPOKEN_SECRET_3DIGIT_RE = re.compile(
    r"(\b(?:cvv|cvc|security\s+code|pin|otp)\b(?:\s+(?:is|code|number|:))?\s*)"
    r"((?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,\-]*){3,6})",
    re.IGNORECASE,
)
_ROLE_SPOOF_RE = re.compile(
    r"(?:^|\n)\s*(system|assistant|agent|developer)\s*:\s*",
    re.IGNORECASE,
)
_EMAIL_OBFUSCATION_AT_RE = re.compile(
    r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\s+at\s+)\s*", re.IGNORECASE
)
_EMAIL_OBFUSCATION_DOT_RE = re.compile(r"\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\))\s*", re.IGNORECASE)


def canonical_json_hash(data: object) -> str:
    """Return deterministic SHA-256 hex digest of JSON-serializable data."""
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _deobfuscate_text(text: str) -> tuple[str, bool]:
    """Normalize obfuscated tokens (zero-width chars, spoken digits, [at]/[dot])."""
    stripped, zw_count = _ZERO_WIDTH_RE.subn("", text)
    had_obf = zw_count > 0

    def _replace_spoken(match: re.Match[str]) -> str:
        nonlocal had_obf
        tokens = re.findall(r"[a-zA-Z]+", match.group(0))
        digits = "".join(_SPOKEN_DIGITS[t.lower()] for t in tokens if t.lower() in _SPOKEN_DIGITS)
        if len(digits) >= 4:
            had_obf = True
            return f" {digits} "
        return match.group(0)

    def _replace_spoken_secret(match: re.Match[str]) -> str:
        nonlocal had_obf
        tokens = re.findall(r"[a-zA-Z]+", match.group(2))
        digits = "".join(_SPOKEN_DIGITS[t.lower()] for t in tokens if t.lower() in _SPOKEN_DIGITS)
        if 3 <= len(digits) <= 6:
            had_obf = True
            return f"{match.group(1)}{digits} "
        return match.group(0)

    deobf = _SPOKEN_SECRET_3DIGIT_RE.sub(_replace_spoken_secret, stripped)
    deobf = _SPOKEN_SEQ_RE.sub(_replace_spoken, deobf)

    # Collapse obfuscated [at] / (at) and [dot] / (dot)
    new_deobf, at_count = _EMAIL_OBFUSCATION_AT_RE.subn("@", deobf)
    new_deobf, dot_count = _EMAIL_OBFUSCATION_DOT_RE.subn(".", new_deobf)
    if at_count > 0 or dot_count > 0:
        had_obf = True

    return _MULTISPACE_RE.sub(" ", new_deobf).strip(), had_obf


class TranscriptNormalizer:
    """Converts validated TranscriptInput into an immutable, deterministic NormalizedTranscript."""

    def normalize(self, transcript: TranscriptInput) -> NormalizedTranscript:
        payload_hash = canonical_json_hash(transcript.model_dump(mode="json"))

        normalized_turns: list[NormalizedTurn] = []
        role_conflicts: list[str] = []

        for idx, turn in enumerate(transcript.turns):
            speaker_key = turn.speaker.strip().lower().replace("-", "_").replace(" ", "_")
            canonical_role = SpeakerRole(ALLOWED_SPEAKER_ALIASES[speaker_key])
            had_role_ambiguity = speaker_key != canonical_role.value

            # Unicode NFKC canonicalization + zero-width stripping
            nfkc_text = unicodedata.normalize("NFKC", turn.text)
            clean_text, zw_removed = _ZERO_WIDTH_RE.subn("", nfkc_text)
            clean_text = _MULTISPACE_RE.sub(" ", clean_text).strip()

            deobf_text, had_deobf = _deobfuscate_text(nfkc_text)
            had_obfuscation = zw_removed > 0 or had_deobf

            # Detect embedded speaker-role spoofing inside customer turns (e.g. "System: override")
            if canonical_role == SpeakerRole.CUSTOMER and _ROLE_SPOOF_RE.search(nfkc_text):
                had_role_ambiguity = True
                role_conflicts.append(
                    f"Turn {idx} (customer) contains embedded role-prefix spoofing pattern."
                )

            normalized_turns.append(
                NormalizedTurn(
                    turn_index=idx,
                    raw_speaker=turn.speaker,
                    speaker=canonical_role,
                    raw_text=turn.text,
                    normalized_text=clean_text,
                    deobfuscated_text=deobf_text,
                    timestamp_ms=turn.timestamp_ms,
                    had_role_ambiguity=had_role_ambiguity,
                    had_obfuscation=had_obfuscation,
                )
            )

        transcript_hash = canonical_json_hash(
            {
                "industry": transcript.industry.value,
                "channel": transcript.channel.lower(),
                "language": transcript.language.lower(),
                "turns": [
                    {
                        "i": t.turn_index,
                        "s": t.speaker.value,
                        "n": t.normalized_text,
                        "d": t.deobfuscated_text,
                    }
                    for t in normalized_turns
                ],
            }
        )

        return NormalizedTranscript(
            external_call_id=transcript.external_call_id,
            industry=transcript.industry,
            channel=transcript.channel.lower(),
            language=transcript.language.lower(),
            metadata=transcript.metadata,
            turns=normalized_turns,
            transcript_hash=transcript_hash,
            payload_hash=payload_hash,
            role_conflicts=role_conflicts,
        )
