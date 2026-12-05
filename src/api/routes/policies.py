"""Configurable policy management endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from src.api.schemas import PolicyUpdateRequest

router = APIRouter(prefix="/api/v1/policies", tags=["Policies"])


@router.get("")
def list_policies(request: Request) -> dict[str, Any]:
    container = request.app.state.container
    policies = container.repo.list_policies()
    return {"items": [p.model_dump(mode="json") for p in policies]}


@router.patch("/{policy_id}")
def update_policy(request: Request, policy_id: str, body: PolicyUpdateRequest) -> dict[str, Any]:
    container = request.app.state.container
    updated = container.repo.update_policy(
        policy_id=policy_id,
        enabled=body.enabled,
        severity=body.severity,
        parameters=body.parameters,
        remediation=body.remediation,
    )
    return updated.model_dump(mode="json")
