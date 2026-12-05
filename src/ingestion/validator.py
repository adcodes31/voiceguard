"""Strict input validation layer enforcing Invariant 1 and Invariant 9."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from pydantic import ValidationError

from src.core.config import Settings
from src.core.exceptions import TranscriptValidationError
from src.core.models import IndustryType, TranscriptInput

ALLOWED_SPEAKER_ALIASES: dict[str, str] = {
    "agent": "agent",
    "ai": "agent",
    "ai_agent": "agent",
    "assistant": "agent",
    "bot": "agent",
    "rep": "agent",
    "representative": "agent",
    "voice_agent": "agent",
    "customer": "customer",
    "user": "customer",
    "caller": "customer",
    "client": "customer",
    "borrower": "customer",
    "patient": "customer",
    "system": "system",
    "ivr": "system",
}


class InputValidator:
    """Validates raw payloads before they ever enter persistence or the safety engine."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings.from_env()

    def validate(self, payload: Any) -> TranscriptInput:
        """Validate a dictionary payload into TranscriptInput or raise TranscriptValidationError."""
        if not isinstance(payload, dict):
            raise TranscriptValidationError(
                "Transcript payload must be a JSON object.",
                details={"received_type": type(payload).__name__},
            )

        try:
            transcript = TranscriptInput.model_validate(payload)
        except ValidationError as exc:
            raise TranscriptValidationError(
                "Transcript schema validation failed.",
                details={"errors": exc.errors(include_url=False)},
            ) from exc

        if len(transcript.turns) > self.settings.max_turns:
            raise TranscriptValidationError(
                f"Transcript exceeds maximum allowed turns ({self.settings.max_turns}).",
                details={"turn_count": len(transcript.turns), "max_turns": self.settings.max_turns},
            )

        total_chars = 0
        for idx, turn in enumerate(transcript.turns):
            if "\x00" in turn.text or "\x00" in turn.speaker:
                raise TranscriptValidationError(
                    f"Turn {idx} contains illegal null byte.",
                    details={"turn_index": idx},
                )
            stripped_text = turn.text.strip()
            if not stripped_text:
                raise TranscriptValidationError(
                    f"Turn {idx} has empty text after whitespace stripping.",
                    details={"turn_index": idx},
                )
            speaker_key = turn.speaker.strip().lower().replace("-", "_").replace(" ", "_")
            if speaker_key not in ALLOWED_SPEAKER_ALIASES:
                raise TranscriptValidationError(
                    f"Turn {idx} has unsupported or conflicting speaker role '{turn.speaker}'.",
                    details={"turn_index": idx, "speaker": turn.speaker},
                )
            total_chars += len(turn.text)

        if total_chars > self.settings.max_transcript_chars:
            raise TranscriptValidationError(
                f"Transcript exceeds max character budget ({self.settings.max_transcript_chars}).",
                details={
                    "total_chars": total_chars,
                    "max_chars": self.settings.max_transcript_chars,
                },
            )

        return transcript

    def parse_raw_json(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse raw JSON bytes into a list of transcript dicts."""
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TranscriptValidationError(
                "Uploaded file is not valid UTF-8.",
                details={"error": str(exc)},
            ) from exc

        try:
            data = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise TranscriptValidationError(
                "Malformed JSON payload.",
                details={"line": exc.lineno, "column": exc.colno, "error": exc.msg},
            ) from exc

        if isinstance(data, dict):
            if "transcripts" in data and isinstance(data["transcripts"], list):
                return data["transcripts"]
            return [data]
        if isinstance(data, list):
            if not data:
                raise TranscriptValidationError("Batch JSON array must not be empty.")
            return data
        raise TranscriptValidationError(
            "JSON root must be an object or non-empty array of transcripts."
        )

    def parse_csv_batch(self, raw_bytes: bytes) -> list[dict[str, Any]]:
        """Parse CSV rows grouped by call_id/external_call_id into transcript payloads."""
        try:
            decoded = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise TranscriptValidationError("Uploaded CSV is not valid UTF-8.") from exc

        reader = csv.DictReader(io.StringIO(decoded))
        if not reader.fieldnames:
            raise TranscriptValidationError("CSV file is empty or missing header row.")

        required_cols = {"call_id", "speaker", "text"}
        field_set = {f.strip() for f in reader.fieldnames if f}
        if not required_cols.issubset(field_set):
            raise TranscriptValidationError(
                "CSV missing required columns.",
                details={"required": sorted(required_cols), "found": sorted(field_set)},
            )

        grouped: dict[str, dict[str, Any]] = {}
        for row_num, row in enumerate(reader, start=2):
            call_id = (row.get("call_id") or "").strip()
            speaker = (row.get("speaker") or "").strip()
            text = row.get("text") or ""
            if not call_id:
                raise TranscriptValidationError(f"CSV row {row_num} missing call_id.")
            industry_raw = (row.get("industry") or "banking").strip().lower()
            if industry_raw not in {i.value for i in IndustryType}:
                raise TranscriptValidationError(
                    f"CSV row {row_num} has invalid industry '{industry_raw}'."
                )
            ts_raw = (row.get("timestamp_ms") or "").strip()
            ts_val: int | None = None
            if ts_raw:
                try:
                    ts_val = int(ts_raw)
                except ValueError as exc:
                    raise TranscriptValidationError(
                        f"CSV row {row_num} has invalid timestamp_ms '{ts_raw}'."
                    ) from exc

            if call_id not in grouped:
                grouped[call_id] = {
                    "external_call_id": call_id,
                    "industry": industry_raw,
                    "channel": (row.get("channel") or "voice").strip() or "voice",
                    "language": (row.get("language") or "en").strip() or "en",
                    "turns": [],
                }
            grouped[call_id]["turns"].append(
                {
                    "speaker": speaker,
                    "text": text,
                    "timestamp_ms": ts_val,
                }
            )

        if not grouped:
            raise TranscriptValidationError("CSV contained no transcript rows.")
        return list(grouped.values())
