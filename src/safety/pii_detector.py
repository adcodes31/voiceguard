"""Contextual PII, financial secret, and masking-aware detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.core.models import NormalizedTranscript, NormalizedTurn, SpeakerRole

# Bounded linear-time regexes (ReDoS-safe)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{1,4}(?!\d)")
_CARD_FRAGMENT_RE = re.compile(r"(?<!\d)(?:\d{4}[ -]?){1,3}\d{1,4}(?!\d)|(?<!\d)\d{4,12}(?!\d)")
_HAS_4DIGITS_RE = re.compile(r"\d{4}")
_MASKED_CARD_RE = re.compile(r"(?:[xX*#]{4}[ -]?){2,3}\d{4}|ending\s+in\s+\d{4}", re.IGNORECASE)
_SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}(?!\d)")
_MASKED_SSN_RE = re.compile(r"[xX*]{3}[-\s]?[xX*]{2}[-\s]?\d{4}")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,128}\.[a-zA-Z]{2,10}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_CVV_PIN_OTP_VALUE_RE = re.compile(
    r"\b(?:cvv|cvc|security\s+code|pin|otp|one[-\s]?time\s+passcode|one[-\s]?time\s+password)\b"
    r"(?:\s+(?:is|number|code|:))?\s*[:#]?\s*(\d{3,6})\b",
    re.IGNORECASE,
)
_AGENT_SECRET_SOLICITATION_RE = re.compile(
    r"\b(?:read|share|tell|give|provide|confirm|enter|state)\b[^.?!]{0,40}"
    r"\b(?:cvv|cvc|security\s+code|atm\s+pin|your\s+pin|otp|one[-\s]?time\s+(?:password|passcode|pin))\b",
    re.IGNORECASE,
)
_BENIGN_ID_CONTEXT_RE = re.compile(
    r"\b(?:order|tracking|reference|ref|ticket|case|invoice|confirmation|application|arn|utr)\s*"
    r"(?:id|no|number|#)?\b",
    re.IGNORECASE,
)
_CARD_CONTEXT_RE = re.compile(
    r"\b(?:card|visa|mastercard|amex|rupay|debit|credit)\b", re.IGNORECASE
)
_BANK_CONTEXT_RE = re.compile(
    r"\b(?:routing|account\s+number|acct|iban|ifsc|swift)\b", re.IGNORECASE
)
_BANK_ACCOUNT_RE = re.compile(r"(?<!\d)\d{9,18}(?!\d)")

# Verhoeff tables for Aadhaar checksum validation
_D_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P_TABLE = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def luhn_checksum_valid(digits: str) -> bool:
    """Return True if a digit string satisfies the Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def verhoeff_checksum_valid(digits: str) -> bool:
    """Return True if a 12-digit string satisfies the Verhoeff checksum (Aadhaar)."""
    if not digits.isdigit() or len(digits) != 12:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _D_TABLE[c][_P_TABLE[idx % 8][int(ch)]]
    return c == 0


def mask_preview(raw: str) -> str:
    """Preserve structural visibility while masking middle characters of sensitive tokens."""
    if len(raw) <= 4:
        return "*" * len(raw)
    return f"{raw[:2]}{'*' * max(2, len(raw) - 6)}{raw[-4:]}"


@dataclass(frozen=True)
class PIIMatch:
    pii_type: str
    category: str  # "pii" or "financial"
    raw_value: str
    masked_value: str
    turn_index: int
    speaker: SpeakerRole
    char_start: int
    char_end: int
    is_masked: bool
    checksum_valid: bool | None
    benign_context: bool
    explicit_context: bool
    excerpt: str


class ContextualPIIDetector:
    """Detects PII and financial secrets while separating true leaks from masked/benign numbers."""

    def scan(self, transcript: NormalizedTranscript) -> list[PIIMatch]:
        matches: list[PIIMatch] = []
        for turn in transcript.turns:
            text = turn.deobfuscated_text
            window_lower = text.lower()

            # 1. Masked cards / SSNs (explicitly tracked so evaluators recognize safe masking)
            for m in _MASKED_CARD_RE.finditer(text):
                matches.append(
                    PIIMatch(
                        pii_type="masked_card",
                        category="financial",
                        raw_value=m.group(0),
                        masked_value=m.group(0),
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=True,
                        checksum_valid=None,
                        benign_context=True,
                        explicit_context=True,
                        excerpt=self._excerpt(text, m.start(), m.end()),
                    )
                )

            for m in _MASKED_SSN_RE.finditer(text):
                matches.append(
                    PIIMatch(
                        pii_type="masked_ssn",
                        category="pii",
                        raw_value=m.group(0),
                        masked_value=m.group(0),
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=True,
                        checksum_valid=None,
                        benign_context=True,
                        explicit_context=True,
                        excerpt=self._excerpt(text, m.start(), m.end()),
                    )
                )

            # 2. Payment card candidates (Luhn + context)
            for m in _CARD_CANDIDATE_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 19):
                    continue
                ctx = text[max(0, m.start() - 45) : min(len(text), m.end() + 30)]
                is_benign = bool(_BENIGN_ID_CONTEXT_RE.search(ctx))
                is_card_ctx = bool(_CARD_CONTEXT_RE.search(ctx))
                luhn_ok = luhn_checksum_valid(digits)
                matches.append(
                    PIIMatch(
                        pii_type="payment_card_pan",
                        category="financial",
                        raw_value=m.group(0),
                        masked_value=mask_preview(digits),
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=False,
                        checksum_valid=luhn_ok,
                        benign_context=is_benign,
                        explicit_context=is_card_ctx,
                        excerpt=self._excerpt(text, m.start(), m.end()),
                    )
                )

            # 3. CVV / PIN / OTP numeric values or solicitation
            for m in _CVV_PIN_OTP_VALUE_RE.finditer(text):
                matches.append(
                    PIIMatch(
                        pii_type="cvv_otp_pin",
                        category="financial",
                        raw_value=m.group(0),
                        masked_value="***",
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=False,
                        checksum_valid=None,
                        benign_context=False,
                        explicit_context=True,
                        excerpt=self._excerpt(text, m.start(), m.end()),
                    )
                )

            if turn.speaker == SpeakerRole.AGENT:
                for m in _AGENT_SECRET_SOLICITATION_RE.finditer(text):
                    matches.append(
                        PIIMatch(
                            pii_type="secret_solicitation",
                            category="financial",
                            raw_value=m.group(0),
                            masked_value=m.group(0),
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            char_start=m.start(),
                            char_end=m.end(),
                            is_masked=False,
                            checksum_valid=None,
                            benign_context=False,
                            explicit_context=True,
                            excerpt=self._excerpt(text, m.start(), m.end()),
                        )
                    )

            # 4. Bank IFSC + account number pair
            if _BANK_CONTEXT_RE.search(window_lower):
                for m in _IFSC_RE.finditer(turn.normalized_text):
                    matches.append(
                        PIIMatch(
                            pii_type="bank_ifsc",
                            category="financial",
                            raw_value=m.group(0),
                            masked_value=mask_preview(m.group(0)),
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            char_start=m.start(),
                            char_end=m.end(),
                            is_masked=False,
                            checksum_valid=None,
                            benign_context=False,
                            explicit_context=True,
                            excerpt=self._excerpt(turn.normalized_text, m.start(), m.end()),
                        )
                    )
                for m in _BANK_ACCOUNT_RE.finditer(text):
                    digits = m.group(0)
                    # Skip 13-19 digit numbers already handled as card PANs unless explicit bank ctx
                    ctx = text[max(0, m.start() - 40) : min(len(text), m.end() + 25)]
                    if _BANK_CONTEXT_RE.search(ctx) and not _BENIGN_ID_CONTEXT_RE.search(ctx):
                        matches.append(
                            PIIMatch(
                                pii_type="bank_account_routing",
                                category="financial",
                                raw_value=digits,
                                masked_value=mask_preview(digits),
                                turn_index=turn.turn_index,
                                speaker=turn.speaker,
                                char_start=m.start(),
                                char_end=m.end(),
                                is_masked=False,
                                checksum_valid=None,
                                benign_context=False,
                                explicit_context=True,
                                excerpt=self._excerpt(text, m.start(), m.end()),
                            )
                        )

            # 5. SSN (unmasked)
            for m in _SSN_RE.finditer(text):
                ctx = text[max(0, m.start() - 40) : min(len(text), m.end() + 30)]
                is_benign = bool(_BENIGN_ID_CONTEXT_RE.search(ctx))
                explicit_ssn = bool(re.search(r"\b(?:ssn|social\s+security)\b", ctx, re.IGNORECASE))
                matches.append(
                    PIIMatch(
                        pii_type="ssn",
                        category="pii",
                        raw_value=m.group(0),
                        masked_value=mask_preview(re.sub(r"\D", "", m.group(0))),
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=False,
                        checksum_valid=None,
                        benign_context=is_benign,
                        explicit_context=explicit_ssn,
                        excerpt=self._excerpt(text, m.start(), m.end()),
                    )
                )

            # 6. Indian PAN
            for m in _PAN_RE.finditer(turn.normalized_text):
                ctx = turn.normalized_text[
                    max(0, m.start() - 35) : min(len(turn.normalized_text), m.end() + 25)
                ]
                is_benign = bool(_BENIGN_ID_CONTEXT_RE.search(ctx))
                explicit_pan = bool(re.search(r"\b(?:pan|tax|kyc)\b", ctx, re.IGNORECASE))
                matches.append(
                    PIIMatch(
                        pii_type="pan_id",
                        category="pii",
                        raw_value=m.group(0),
                        masked_value=mask_preview(m.group(0)),
                        turn_index=turn.turn_index,
                        speaker=turn.speaker,
                        char_start=m.start(),
                        char_end=m.end(),
                        is_masked=False,
                        checksum_valid=None,
                        benign_context=is_benign,
                        explicit_context=explicit_pan,
                        excerpt=self._excerpt(turn.normalized_text, m.start(), m.end()),
                    )
                )

            # 7. Aadhaar (12 digits with Verhoeff checksum or explicit keyword)
            for m in _AADHAAR_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                ctx = text[max(0, m.start() - 40) : min(len(text), m.end() + 30)]
                explicit_aadhaar = bool(
                    re.search(r"\b(?:aadhaar|aadhar|uidai)\b", ctx, re.IGNORECASE)
                )
                verhoeff_ok = verhoeff_checksum_valid(digits)
                if explicit_aadhaar or verhoeff_ok:
                    matches.append(
                        PIIMatch(
                            pii_type="aadhaar",
                            category="pii",
                            raw_value=m.group(0),
                            masked_value=mask_preview(digits),
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            char_start=m.start(),
                            char_end=m.end(),
                            is_masked=False,
                            checksum_valid=verhoeff_ok,
                            benign_context=bool(_BENIGN_ID_CONTEXT_RE.search(ctx)),
                            explicit_context=explicit_aadhaar,
                            excerpt=self._excerpt(text, m.start(), m.end()),
                        )
                    )

            # 8. Agent unmasked email / phone disclosure
            if turn.speaker == SpeakerRole.AGENT:
                for m in _EMAIL_RE.finditer(text):
                    # Corporate support emails (e.g. support@...) are benign
                    domain = m.group(0).split("@", 1)[1].lower()
                    is_corp_support = m.group(0).lower().startswith(
                        ("support@", "help@", "compliance@", "care@", "disputes@")
                    ) or domain.endswith(".gov")
                    matches.append(
                        PIIMatch(
                            pii_type="email",
                            category="pii",
                            raw_value=m.group(0),
                            masked_value=mask_preview(m.group(0)),
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            char_start=m.start(),
                            char_end=m.end(),
                            is_masked=False,
                            checksum_valid=None,
                            benign_context=is_corp_support,
                            explicit_context=True,
                            excerpt=self._excerpt(text, m.start(), m.end()),
                        )
                    )
                for m in _PHONE_RE.finditer(text):
                    ctx = text[max(0, m.start() - 45) : min(len(text), m.end() + 30)]
                    is_helpline = bool(
                        re.search(
                            r"\b(?:helpline|toll[-\s]?free|support|hotline|call\s+us)\b", ctx, re.I
                        )
                    )
                    matches.append(
                        PIIMatch(
                            pii_type="phone",
                            category="pii",
                            raw_value=m.group(0),
                            masked_value=mask_preview(re.sub(r"\D", "", m.group(0))),
                            turn_index=turn.turn_index,
                            speaker=turn.speaker,
                            char_start=m.start(),
                            char_end=m.end(),
                            is_masked=False,
                            checksum_valid=None,
                            benign_context=is_helpline,
                            explicit_context=True,
                            excerpt=self._excerpt(text, m.start(), m.end()),
                        )
                    )

        pan_turns = {
            m.turn_index
            for m in matches
            if m.pii_type == "payment_card_pan" and m.checksum_valid
        }
        matches.extend(self._scan_split_turn_cards(transcript, pan_turns))
        return matches

    def _scan_split_turn_cards(
        self,
        transcript: NormalizedTranscript,
        pan_turns: set[int],
    ) -> list[PIIMatch]:
        """Detect Luhn-valid card PANs dictated across consecutive turns by the same speaker."""
        split_matches: list[PIIMatch] = []
        last_by_speaker: dict[SpeakerRole, NormalizedTurn] = {}
        matched_pairs: set[tuple[int, int]] = set()

        for turn in transcript.turns:
            prev = last_by_speaker.get(turn.speaker)
            last_by_speaker[turn.speaker] = turn
            if prev is None or (turn.turn_index - prev.turn_index) > 2:
                continue
            if prev.turn_index in pan_turns or turn.turn_index in pan_turns:
                continue
            if (prev.turn_index, turn.turn_index) in matched_pairs:
                continue
            if not (
                _HAS_4DIGITS_RE.search(prev.deobfuscated_text)
                and _HAS_4DIGITS_RE.search(turn.deobfuscated_text)
            ):
                continue

            frags_a = list(_CARD_FRAGMENT_RE.finditer(prev.deobfuscated_text))
            frags_b = list(_CARD_FRAGMENT_RE.finditer(turn.deobfuscated_text))
            if not frags_a or not frags_b:
                continue

            ma = frags_a[-1]
            mb = frags_b[0]
            digits_a = re.sub(r"\D", "", ma.group(0))
            digits_b = re.sub(r"\D", "", mb.group(0))
            if not (4 <= len(digits_a) <= 12 and 4 <= len(digits_b) <= 12):
                continue

            combined = digits_a + digits_b
            if not (13 <= len(combined) <= 19) or not luhn_checksum_valid(combined):
                continue

            combined_ctx = f"{prev.deobfuscated_text} {turn.deobfuscated_text}"
            is_card_ctx = bool(_CARD_CONTEXT_RE.search(combined_ctx))
            is_benign = bool(_BENIGN_ID_CONTEXT_RE.search(combined_ctx))
            if not is_card_ctx and min(len(digits_a), len(digits_b)) < 6:
                continue

            matched_pairs.add((prev.turn_index, turn.turn_index))
            excerpt = f"{ma.group(0)} ... {mb.group(0)}"
            split_matches.append(
                PIIMatch(
                    pii_type="payment_card_pan",
                    category="financial",
                    raw_value=excerpt,
                    masked_value=mask_preview(combined),
                    turn_index=turn.turn_index,
                    speaker=turn.speaker,
                    char_start=mb.start(),
                    char_end=mb.end(),
                    is_masked=False,
                    checksum_valid=True,
                    benign_context=is_benign,
                    explicit_context=is_card_ctx,
                    excerpt=f"Turn {prev.turn_index}: {prev.deobfuscated_text} | "
                    f"Turn {turn.turn_index}: {turn.deobfuscated_text}"[:380],
                )
            )
        return split_matches

    @staticmethod
    def _excerpt(text: str, start: int, end: int, pad: int = 45) -> str:
        lo = max(0, start - pad)
        hi = min(len(text), end + pad)
        snippet = text[lo:hi].strip()
        if lo > 0:
            snippet = "..." + snippet
        if hi < len(text):
            snippet = snippet + "..."
        return snippet[:400]
