"""Batch ingestion (JSON and CSV upload) and progress tracking endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, File, Form, Query, Request, UploadFile, status

from src.api.schemas import BatchJsonSubmitRequest
from src.core.exceptions import TranscriptValidationError

router = APIRouter(prefix="/api/v1/batches", tags=["Batches"])


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def submit_batch_json(request: Request, body: BatchJsonSubmitRequest) -> dict[str, Any]:
    container = request.app.state.container
    return container.ingestion.submit_batch(
        items=body.transcripts,
        batch_name=body.batch_name,
        sync=body.sync,
    )


@router.post("/upload", status_code=status.HTTP_202_ACCEPTED)
async def upload_batch_file(
    request: Request,
    file: UploadFile = File(...),
    batch_name: str = Form(default="uploaded-batch"),
    sync: bool = Query(default=False),
) -> dict[str, Any]:
    container = request.app.state.container
    raw_bytes = await file.read()
    if not raw_bytes:
        raise TranscriptValidationError("Uploaded batch file is empty.")

    filename = (file.filename or "").lower()
    if filename.endswith(".csv"):
        items = container.ingestion.validator.parse_csv_batch(raw_bytes)
    elif filename.endswith(".json") or (file.content_type and "json" in file.content_type):
        items = container.ingestion.validator.parse_raw_json(raw_bytes)
    else:
        # Try JSON first, fall back to CSV error if malformed
        try:
            items = container.ingestion.validator.parse_raw_json(raw_bytes)
        except TranscriptValidationError:
            items = container.ingestion.validator.parse_csv_batch(raw_bytes)

    return container.ingestion.submit_batch(items=items, batch_name=batch_name, sync=sync)


@router.get("")
def list_batches(request: Request, limit: int = Query(default=25, ge=1, le=100)) -> dict[str, Any]:
    container = request.app.state.container
    return {"items": container.repo.list_batches(limit=limit)}


@router.get("/{batch_id}")
def get_batch_status(request: Request, batch_id: str) -> dict[str, Any]:
    container = request.app.state.container
    return container.repo.get_batch(batch_id)
