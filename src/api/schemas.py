"""API request and response Pydantic schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from src.core.models import Severity


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    severity: Severity | None = None
    parameters: dict[str, Any] | None = None
    remediation: str | None = Field(default=None, min_length=5, max_length=500)


class BatchJsonSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_name: str = Field(default="batch-audit", min_length=1, max_length=128)
    sync: bool = False
    transcripts: list[dict[str, Any]] = Field(..., min_length=1, max_length=2000)
