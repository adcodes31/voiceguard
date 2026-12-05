"""Structured domain exceptions for explicit failure handling and observability."""

from __future__ import annotations

from typing import Any


class VoiceGuardError(Exception):
    """Base exception for all VoiceGuard domain and infrastructure errors."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class TranscriptValidationError(VoiceGuardError):
    """Raised when an input transcript fails structural or safety boundary checks."""

    status_code = 422
    error_code = "INVALID_TRANSCRIPT"


class IdempotencyConflictError(VoiceGuardError):
    """Raised when an idempotency key is reused with a different payload hash."""

    status_code = 409
    error_code = "IDEMPOTENCY_CONFLICT"


class QueueBackpressureError(VoiceGuardError):
    """Raised when the bounded job queue reaches capacity."""

    status_code = 503
    error_code = "QUEUE_BACKPRESSURE"


class AuditNotFoundError(VoiceGuardError):
    """Raised when a requested transcript, job, or audit record does not exist."""

    status_code = 404
    error_code = "AUDIT_NOT_FOUND"


class PolicyNotFoundError(VoiceGuardError):
    """Raised when a requested policy identifier does not exist."""

    status_code = 404
    error_code = "POLICY_NOT_FOUND"


class PolicyEvaluationError(VoiceGuardError):
    """Raised when a policy evaluator fails unexpectedly (never silently skipped)."""

    status_code = 500
    error_code = "POLICY_EVALUATION_FAILED"


class InvalidStateTransitionError(VoiceGuardError):
    """Raised on illegal job or entity state transitions."""

    status_code = 409
    error_code = "INVALID_STATE_TRANSITION"
