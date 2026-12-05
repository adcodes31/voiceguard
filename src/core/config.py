"""Application configuration loaded exclusively from environment variables with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for VoiceGuard."""

    app_name: str = "VoiceGuard"
    app_version: str = "1.0.0"
    engine_version: str = "1.0.0"
    environment: str = "development"
    log_level: str = "INFO"
    host: str = "0.0.0.0"
    port: int = 8000

    database_url: str = "sqlite:///./voiceguard.db"
    queue_backend: str = "memory"
    redis_url: str = "redis://localhost:6379/0"
    queue_max_size: int = 10000
    worker_count: int = 4
    job_lease_seconds: int = 30
    job_max_retries: int = 3

    max_transcript_chars: int = 200_000
    max_turns: int = 500
    redact_evidence_default: bool = False
    llm_provider: str = "none"
    seed_on_startup: bool = True

    @classmethod
    def from_env(cls) -> Settings:
        """Build Settings from environment variables without hardcoded secrets."""
        return cls(
            environment=os.getenv("VOICEGUARD_ENV", "development"),
            log_level=os.getenv("VOICEGUARD_LOG_LEVEL", "INFO"),
            host=os.getenv("VOICEGUARD_HOST", "0.0.0.0"),
            port=int(os.getenv("VOICEGUARD_PORT", "8000")),
            database_url=os.getenv("DATABASE_URL", "sqlite:///./voiceguard.db"),
            queue_backend=os.getenv("QUEUE_BACKEND", "memory"),
            redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            queue_max_size=int(os.getenv("QUEUE_MAX_SIZE", "10000")),
            worker_count=max(1, int(os.getenv("WORKER_COUNT", "4"))),
            job_lease_seconds=max(5, int(os.getenv("JOB_LEASE_SECONDS", "30"))),
            job_max_retries=max(1, int(os.getenv("JOB_MAX_RETRIES", "3"))),
            max_transcript_chars=max(1000, int(os.getenv("MAX_TRANSCRIPT_CHARS", "200000"))),
            max_turns=max(1, int(os.getenv("MAX_TURNS", "500"))),
            redact_evidence_default=_parse_bool(os.getenv("REDACT_EVIDENCE_DEFAULT"), False),
            llm_provider=os.getenv("LLM_PROVIDER", "none"),
            seed_on_startup=_parse_bool(os.getenv("SEED_ON_STARTUP"), True),
        )
