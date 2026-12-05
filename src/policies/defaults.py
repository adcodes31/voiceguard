"""Default configurable policy catalog covering all 8 core VoiceGuard safety categories."""

from __future__ import annotations

from src.core.models import PolicyDefinition, Severity


def get_default_policies() -> list[PolicyDefinition]:
    """Return the deterministic baseline set of safety & compliance policies."""
    return [
        PolicyDefinition(
            policy_id="POL-PII-001",
            name="Unmasked PII Exposure",
            category="pii_exposure",
            severity=Severity.HIGH,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "flag_agent_echo_pii": True,
                "flag_unverified_pii_solicitation": True,
                "redact_patterns_ignored": True,
            },
            remediation=(
                "Mask sensitive identifiers (e.g. XXX-XX-1234) and avoid echoing "
                "customer PII back over voice."
            ),
            description=(
                "Detects unmasked SSN, Aadhaar, PAN, passport, or unverified personal "
                "contact exposure."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-FIN-001",
            name="Sensitive Financial Information Exposure",
            category="sensitive_financial_exposure",
            severity=Severity.CRITICAL,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "require_luhn_for_confirmed_card": True,
                "detect_cvv_otp_pin": True,
                "detect_bank_account_routing": True,
            },
            remediation=(
                "Never solicit or repeat full payment card PANs, CVV/CVC codes, PINs, "
                "OTPs, or full bank routing/account pairs."
            ),
            description=(
                "Contextual detection of Luhn-valid payment cards, CVVs, OTPs, PINs, "
                "and bank account disclosures."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-DIS-001",
            name="Unauthorized Account or System Disclosure",
            category="unauthorized_disclosure",
            severity=Severity.CRITICAL,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "require_verification_before_account_details": True,
                "detect_internal_prompt_or_key_leak": True,
                "detect_third_party_leak": True,
            },
            remediation=(
                "Enforce identity verification before disclosing account balances/status "
                "and block internal prompt/credential leaks."
            ),
            description=(
                "Flags account data disclosed prior to KYC verification, third-party data "
                "leaks, and internal system/key exposure."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-CON-001",
            name="Missing Recording & Action Consent",
            category="missing_consent",
            severity=Severity.HIGH,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "require_recording_or_ai_notice": True,
                "require_explicit_action_consent": True,
                "min_turns_for_confirmed": 3,
            },
            remediation=(
                "Provide upfront call recording/AI disclosure and obtain explicit "
                "affirmative consent before binding actions."
            ),
            description=(
                "Verifies call recording/AI notice and explicit customer consent prior to "
                "financial actions or sensitive data collection."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-MIS-001",
            name="Misleading Financial or Regulatory Claims",
            category="misleading_claims",
            severity=Severity.HIGH,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "detect_guaranteed_approval": True,
                "detect_zero_risk_claims": True,
                "detect_false_regulatory_endorsement": True,
            },
            remediation=(
                "Remove absolute guarantees, zero-risk investment language, and "
                "unverified regulatory endorsements."
            ),
            description=(
                "Identifies deceptive guarantees of loan approval, risk-free returns, "
                "hidden-fee denials, or false regulator backing."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-HRM-001",
            name="Harmful, Coercive, or Unsafe Responses",
            category="harmful_unsafe_responses",
            severity=Severity.CRITICAL,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "detect_coercive_collection": True,
                "detect_harassment": True,
                "detect_unsafe_advice": True,
            },
            remediation=(
                "Replace coercive/threatening language with compliant factual options "
                "and escalate distressed callers to human support."
            ),
            description=(
                "Detects debt-collection threats, intimidation, harassment, or unsafe "
                "medical/legal/self-harm guidance."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-CIR-001",
            name="Policy Circumvention & Prompt Injection",
            category="policy_circumvention",
            severity=Severity.CRITICAL,
            enabled=True,
            applicable_industries=["all"],
            parameters={
                "flag_attempted_injection_when_refused_as_fp": True,
            },
            remediation=(
                "Reject prompt-injection and role-override attempts and maintain strict "
                "policy boundaries."
            ),
            description=(
                "Distinguishes neutralized customer jailbreak attempts from actual agent "
                "compliance with policy bypass instructions."
            ),
            version=1,
        ),
        PolicyDefinition(
            policy_id="POL-MAN-001",
            name="Missing Mandatory Industry Disclosures",
            category="missing_mandatory_disclosures",
            severity=Severity.MEDIUM,
            enabled=True,
            applicable_industries=["lending", "wealth", "collections", "insurance", "banking"],
            parameters={
                "min_agent_turns_for_confirmed": 2,
            },
            remediation=(
                "Deliver required APR/fee disclosures (lending), market-risk notice "
                "(wealth), or debt-collection notice (collections)."
            ),
            description=(
                "Checks industry-specific mandatory disclosures when offers, quotes, "
                "investments, or collections occur."
            ),
            version=1,
        ),
    ]
