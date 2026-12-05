"""Transcript audit ingestion, lookup, and job recovery endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Header, Query, Request, Response, status

router = APIRouter(prefix="/api/v1", tags=["Audits"])


@router.post("/audits")
def submit_audit(
    request: Request,
    response: Response,
    payload: dict[str, Any] = Body(...),
    sync: bool = Query(default=True),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    container = request.app.state.container
    result = container.ingestion.submit_transcript(
        payload=payload,
        idempotency_key=idempotency_key,
        sync=sync,
    )
    if result["idempotent_replay"]:
        response.status_code = status.HTTP_200_OK
    elif sync and result.get("status") == "COMPLETED":
        response.status_code = status.HTTP_201_CREATED
    else:
        response.status_code = status.HTTP_202_ACCEPTED
    return result


@router.get("/audits")
def list_audits(
    request: Request,
    severity: str | None = Query(default=None),
    risk_tier: str | None = Query(default=None),
    industry: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    container = request.app.state.container
    return container.repo.list_audits(
        severity=severity,
        risk_tier=risk_tier,
        industry=industry,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/audits/{audit_id}")
def get_audit(request: Request, audit_id: str) -> dict[str, Any]:
    container = request.app.state.container
    return container.repo.get_audit_report(audit_id)


@router.get("/jobs/failed")
def list_failed_jobs(
    request: Request, limit: int = Query(default=50, ge=1, le=200)
) -> dict[str, Any]:
    container = request.app.state.container
    return {"items": container.repo.list_failed_jobs(limit=limit)}


@router.get("/jobs/{job_id}")
def get_job_status(request: Request, job_id: str) -> dict[str, Any]:
    container = request.app.state.container
    return container.repo.get_job_status(job_id)


@router.post("/jobs/{job_id}/retry")
def retry_failed_job(request: Request, job_id: str) -> dict[str, Any]:
    container = request.app.state.container
    retried_id = container.repo.retry_job(job_id)
    container.queue.enqueue(retried_id)
    container.metrics.set_queue_depth(container.queue.size())
    return {"job_id": retried_id, "status": "PENDING", "requeued": True}
