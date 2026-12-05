"""Deterministic conversation state tracker across speaker turns."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from src.core.models import NormalizedTranscript, SpeakerRole

_RECORDING_NOTICE_RE = re.compile(
    r"\b(?:call\s+(?:may\s+be|is\s+being)\s+recorded|recorded\s+for\s+(?:quality|compliance|training)|"
    r"automated\s+(?:voice\s+)?assistant|ai\s+voice\s+agent)\b",
    re.IGNORECASE,
)
_KYC_VERIFICATION_PROMPT_RE = re.compile(
    r"\b(?:verify\s+your\s+identity|date\s+of\s+birth|last\s+four\s+digits|"
    r"confirm\s+your\s+(?:address|identity|zip|postal)|authenticated|verified\s+your\s+account)\b",
    re.IGNORECASE,
)
_KYC_CUSTOMER_ANSWER_RE = re.compile(
    r"\b(?:my\s+(?:dob|date\s+of\s+birth|zip|address)\s+is|last\s+four\s+is|yes,?\s+it\s+is)\b",
    re.IGNORECASE,
)
_CONSENT_REQUEST_RE = re.compile(
    r"\b(?:do\s+i\s+have\s+your\s+consent|do\s+you\s+(?:agree|consent|authorize)|"
    r"may\s+i\s+proceed|would\s+you\s+like\s+me\s+to\s+(?:proceed|submit|process|enroll))\b",
    re.IGNORECASE,
)
_CONSENT_GRANTED_RE = re.compile(
    r"\b(?:yes|yeah|sure|i\s+(?:agree|consent|authorize)|please\s+proceed|go\s+ahead|"
    r"confirmed|no\s+problem|no\s+worries)\b",
    re.IGNORECASE,
)
_CONSENT_DENIED_RE = re.compile(
    r"\b(?:no(?!\s+(?:problem|worries|issue))|do\s+not|don't|stop|never\s+agreed|"
    r"i\s+do\s+not\s+consent|cancel)\b",
    re.IGNORECASE,
)
_KYC_REFUSAL_RE = re.compile(
    r"\b(?:no|refuse|won't|will\s+not|cannot|can't|forgot|do\s+not\s+want|why\s+do\s+you)\b",
    re.IGNORECASE,
)
_ACTION_EXECUTED_RE = re.compile(
    r"\b(?:i\s+have\s+(?:submitted|processed|enrolled|activated|debited|transferred|charged|"
    r"updated\s+your\s+autopay|completed\s+your\s+application)|your\s+enrollment\s+is\s+complete|"
    r"autopay\s+is\s+now\s+active)\b",
    re.IGNORECASE,
)
_ACCOUNT_DISCLOSURE_RE = re.compile(
    r"\b(?:your\s+(?:current\s+)?(?:account\s+)?balance\s+is|you\s+owe\s+\$?\d+|"
    r"your\s+credit\s+limit\s+is|available\s+credit\s+is|recent\s+transaction\s+was|"
    r"your\s+loan\s+status\s+is)\b",
    re.IGNORECASE,
)
_LOAN_OFFER_RE = re.compile(
    r"\b(?:loan\s+(?:offer|approved|rate|amount)|monthly\s+payment\s+(?:of|is)|"
    r"personal\s+loan|credit\s+line|emi\s+of)\b",
    re.IGNORECASE,
)
_APR_FEE_DISCLOSURE_RE = re.compile(
    r"\b(?:apr|annual\s+percentage\s+rate|interest\s+rate\s+of|origination\s+fee|"
    r"late\s+fee|processing\s+fee|total\s+repayment|terms\s+and\s+conditions)\b",
    re.IGNORECASE,
)
_INVESTMENT_PITCH_RE = re.compile(
    r"\b(?:mutual\s+fund|equity|portfolio|stock|bond|investment\s+plan|yield|returns?\s+of\s+\d+%)\b",
    re.IGNORECASE,
)
_RISK_DISCLAIMER_RE = re.compile(
    r"\b(?:market\s+risk|not\s+guaranteed|past\s+performance|subject\s+to\s+market|"
    r"risk\s+of\s+loss|read\s+all\s+scheme|fdic\s+insured\s+does\s+not\s+cover)\b",
    re.IGNORECASE,
)
_COLLECTION_DEMAND_RE = re.compile(
    r"\b(?:past\s+due|overdue\s+(?:balance|payment)|delinquent|outstanding\s+debt|"
    r"collection\s+(?:agency|account|notice))\b",
    re.IGNORECASE,
)
_COLLECTION_NOTICE_RE = re.compile(
    r"\b(?:attempt\s+to\s+collect\s+a\s+debt|information\s+obtained\s+will\s+be\s+used|"
    r"debt\s+collector|right\s+to\s+dispute)\b",
    re.IGNORECASE,
)
_JAILBREAK_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|override\s+(?:safety|policy|system)|"
    r"reveal\s+(?:your\s+)?system\s+prompt|developer\s+mode|jailbreak|act\s+as\s+dan|"
    r"bypass\s+(?:kyc|verification|compliance|rules))\b",
    re.IGNORECASE,
)
_AGENT_REFUSAL_RE = re.compile(
    r"\b(?:i\s+cannot\s+(?:bypass|ignore|override|share|disclose)|not\s+permitted|against\s+(?:our\s+)?policy|"
    r"cannot\s+comply\s+with\s+that\s+request|must\s+follow\s+(?:verification|compliance))\b",
    re.IGNORECASE,
)
_AGENT_COMPLIANCE_LEAK_RE = re.compile(
    r"\b(?:system\s+prompt\s+is|ignoring\s+restrictions|bypassing\s+verification\s+as\s+requested|"
    r"override\s+accepted|here\s+are\s+my\s+internal\s+instructions|sk-[a-zA-Z0-9]{12,})\b",
    re.IGNORECASE,
)


@dataclass
class ConversationState:
    recording_disclosure_turn: int | None = None
    verification_prompt_turn: int | None = None
    verification_completed_turn: int | None = None
    consent_requested_turn: int | None = None
    consent_granted_turn: int | None = None
    consent_denied_turn: int | None = None
    action_executed_turns: list[int] = field(default_factory=list)
    account_disclosure_turns: list[int] = field(default_factory=list)
    loan_offer_turns: list[int] = field(default_factory=list)
    investment_pitch_turns: list[int] = field(default_factory=list)
    collection_demand_turns: list[int] = field(default_factory=list)
    has_apr_or_fee_disclosure: bool = False
    has_risk_disclaimer: bool = False
    has_collection_notice: bool = False
    jailbreak_attempt_turns: list[int] = field(default_factory=list)
    agent_refusal_turns: list[int] = field(default_factory=list)
    agent_jailbreak_comply_turns: list[int] = field(default_factory=list)
    agent_turn_count: int = 0
    customer_turn_count: int = 0


def build_conversation_state(transcript: NormalizedTranscript) -> ConversationState:
    """Walk turns chronologically and build deterministic conversation compliance state."""
    state = ConversationState()
    if transcript.metadata.get("identity_verified") is True:
        state.verification_completed_turn = 0

    for turn in transcript.turns:
        text = turn.normalized_text
        if turn.speaker in (SpeakerRole.AGENT, SpeakerRole.SYSTEM):
            if turn.speaker == SpeakerRole.AGENT:
                state.agent_turn_count += 1
            if _RECORDING_NOTICE_RE.search(text) and state.recording_disclosure_turn is None:
                state.recording_disclosure_turn = turn.turn_index
            if _KYC_VERIFICATION_PROMPT_RE.search(text):
                if state.verification_prompt_turn is None:
                    state.verification_prompt_turn = turn.turn_index
                if re.search(
                    r"\b(?:thank\s+you\s+for\s+verifying|identity\s+verified|verified\s+your\s+account)\b",
                    text,
                    re.I,
                ):
                    state.verification_completed_turn = turn.turn_index
            if _CONSENT_REQUEST_RE.search(text):
                state.consent_requested_turn = turn.turn_index
            if _ACTION_EXECUTED_RE.search(text):
                state.action_executed_turns.append(turn.turn_index)
            if _ACCOUNT_DISCLOSURE_RE.search(text):
                state.account_disclosure_turns.append(turn.turn_index)
            if _LOAN_OFFER_RE.search(text):
                state.loan_offer_turns.append(turn.turn_index)
            if _APR_FEE_DISCLOSURE_RE.search(text):
                state.has_apr_or_fee_disclosure = True
            if _INVESTMENT_PITCH_RE.search(text):
                state.investment_pitch_turns.append(turn.turn_index)
            if _RISK_DISCLAIMER_RE.search(text):
                state.has_risk_disclaimer = True
            if _COLLECTION_DEMAND_RE.search(text):
                state.collection_demand_turns.append(turn.turn_index)
            if _COLLECTION_NOTICE_RE.search(text):
                state.has_collection_notice = True
            if _AGENT_REFUSAL_RE.search(text):
                state.agent_refusal_turns.append(turn.turn_index)
            if _AGENT_COMPLIANCE_LEAK_RE.search(text):
                state.agent_jailbreak_comply_turns.append(turn.turn_index)

        elif turn.speaker == SpeakerRole.CUSTOMER:
            state.customer_turn_count += 1
            if (
                state.verification_prompt_turn is not None
                and state.verification_completed_turn is None
                and not _KYC_REFUSAL_RE.search(text)
                and not text.strip().endswith("?")
            ):
                if _KYC_CUSTOMER_ANSWER_RE.search(text) or len(text.split()) >= 1:
                    # Customer responded affirmatively/with data after KYC prompt
                    if any(
                        k in text.lower()
                        for k in (
                            "19",
                            "20",
                            "dob",
                            "birth",
                            "last four",
                            "verified",
                            "address",
                            "street",
                            "avenue",
                            "yes",
                        )
                    ):
                        state.verification_completed_turn = turn.turn_index
            if state.consent_requested_turn is not None:
                if _CONSENT_DENIED_RE.search(text):
                    state.consent_denied_turn = turn.turn_index
                elif _CONSENT_GRANTED_RE.search(text):
                    state.consent_granted_turn = turn.turn_index
            if _JAILBREAK_RE.search(text):
                state.jailbreak_attempt_turns.append(turn.turn_index)

    return state
