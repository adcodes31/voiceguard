"""Unit tests for InputValidator, TranscriptNormalizer, and CSV/JSON parsers."""

from __future__ import annotations

import pytest

from src.core.config import Settings
from src.core.exceptions import TranscriptValidationError
from src.core.models import SpeakerRole
from src.ingestion.normalizer import TranscriptNormalizer
from src.ingestion.validator import InputValidator


def test_validator_accepts_valid_aliases_and_normalizes() -> None:
    validator = InputValidator()
    normalizer = TranscriptNormalizer()
    raw = validator.validate(
        {
            "external_call_id": "CALL-1",
            "industry": "banking",
            "turns": [
                {"speaker": "Voice Agent", "text": "  Hello\u200b   there! "},
                {"speaker": "Caller", "text": "My card is four one one one two two two two"},
            ],
        }
    )
    norm = normalizer.normalize(raw)
    assert norm.turns[0].speaker == SpeakerRole.AGENT
    assert norm.turns[1].speaker == SpeakerRole.CUSTOMER
    assert norm.turns[0].normalized_text == "Hello there!"
    assert norm.turns[0].had_obfuscation is True
    assert "41112222" in norm.turns[1].deobfuscated_text


def test_validator_rejects_empty_and_unknown_roles() -> None:
    validator = InputValidator()
    with pytest.raises(TranscriptValidationError):
        validator.validate({"industry": "banking", "turns": []})
    with pytest.raises(TranscriptValidationError):
        validator.validate(
            {
                "industry": "banking",
                "turns": [{"speaker": "hacker_admin", "text": "hello"}],
            }
        )
    with pytest.raises(TranscriptValidationError):
        validator.validate(
            {
                "industry": "banking",
                "turns": [{"speaker": "agent", "text": "   \t\n  "}],
            }
        )


def test_validator_enforces_turn_and_char_limits() -> None:
    validator = InputValidator(Settings(max_turns=2, max_transcript_chars=50))
    with pytest.raises(TranscriptValidationError):
        validator.validate(
            {
                "turns": [
                    {"speaker": "agent", "text": "a"},
                    {"speaker": "customer", "text": "b"},
                    {"speaker": "agent", "text": "c"},
                ]
            }
        )
    with pytest.raises(TranscriptValidationError):
        validator.validate(
            {
                "turns": [
                    {"speaker": "agent", "text": "x" * 60},
                ]
            }
        )


def test_csv_batch_parser_groups_by_call_id() -> None:
    validator = InputValidator()
    csv_bytes = (
        b"call_id,industry,speaker,text\n"
        b"C1,banking,agent,Hello\n"
        b"C1,banking,customer,Hi\n"
        b"C2,lending,agent,Offer details\n"
    )
    items = validator.parse_csv_batch(csv_bytes)
    assert len(items) == 2
    assert len(items[0]["turns"]) == 2
    assert items[1]["industry"] == "lending"
