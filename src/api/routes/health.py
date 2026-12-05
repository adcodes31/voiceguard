"""Health check and Prometheus metrics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

router = APIRouter(tags=["Observability"])


@router.get("/api/v1/health")
def health(request: Request) -> dict:
    container = request.app.state.container
    return {
        "status": "ok",
        "service": container.settings.app_name,
        "version": container.settings.app_version,
        "engine_version": container.settings.engine_version,
        "queue_backend": container.settings.queue_backend,
        "queue_depth": container.queue.size(),
        "queue_capacity": container.queue.capacity(),
        "worker_count": container.settings.worker_count,
    }


@router.get("/metrics")
def prometheus_metrics(request: Request) -> Response:
    container = request.app.state.container
    container.metrics.set_queue_depth(container.queue.size())
    payload = container.metrics.prometheus_payload()
    return Response(content=payload, media_type="text/plain; version=0.0.4; charset=utf-8")
