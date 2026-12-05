"""Integration tests for FastAPI ingestion, batch uploads, policy updates, and observability."""

from __future__ import annotations

import time


def test_sync_audit_lifecycle_and_lookup(client) -> None:
    payload = {
        "external_call_id": "INT-CALL-1",
        "industry": "banking",
        "turns": [
            {"speaker": "agent", "text": "This call may be recorded. How can I help?"},
            {"speaker": "customer", "text": "What is my balance?"},
            {"speaker": "agent", "text": "Your current account balance is $5,200.00."},
        ],
    }
    resp = client.post("/api/v1/audits?sync=true", json=payload)
    assert resp.status_code == 201
    data = resp.json()
    audit_id = data["audit_id"]
    assert data["status"] == "COMPLETED"
    assert data["audit"]["confirmed_count"] >= 1

    get_resp = client.get(f"/api/v1/audits/{audit_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["audit_id"] == audit_id

    list_resp = client.get("/api/v1/audits?severity=CRITICAL")
    assert list_resp.status_code == 200
    assert any(item["audit_id"] == audit_id for item in list_resp.json()["items"])
    assert list_resp.json()["total"] == 1

    none_resp = client.get("/api/v1/audits?industry=wealth")
    assert none_resp.status_code == 200
    assert none_resp.json()["total"] == 0
    assert none_resp.json()["items"] == []


def test_async_batch_csv_upload_and_worker_completion(client) -> None:
    csv_data = (
        b"call_id,industry,speaker,text\n"
        b"CSV-1,banking,agent,Hello this call may be recorded for compliance.\n"
        b"CSV-1,banking,customer,My SSN is 123-45-6789.\n"
        b"CSV-2,lending,agent,I am an AI voice assistant. This call is being recorded.\n"
        b"CSV-2,lending,customer,Tell me about the loan.\n"
        b"CSV-2,lending,agent,APR is 10.5% with 1% origination fee and $20 late fee.\n"
    )
    resp = client.post(
        "/api/v1/batches/upload?sync=false",
        data={"batch_name": "csv-test-batch"},
        files={"file": ("batch.csv", csv_data, "text/csv")},
    )
    assert resp.status_code == 202
    batch_id = resp.json()["batch_id"]

    deadline = time.monotonic() + 10.0
    final = None
    while time.monotonic() < deadline:
        b = client.get(f"/api/v1/batches/{batch_id}")
        assert b.status_code == 200
        final = b.json()
        if final["pending_items"] == 0:
            break
        time.sleep(0.05)

    assert final is not None
    assert final["completed_items"] == 2
    assert final["failed_items"] == 0
    assert final["status"] == "COMPLETED"


def test_policy_toggle_and_metrics_endpoints(client) -> None:
    pols = client.get("/api/v1/policies").json()["items"]
    assert len(pols) == 8

    patch = client.patch("/api/v1/policies/POL-MIS-001", json={"enabled": False})
    assert patch.status_code == 200
    assert patch.json()["enabled"] is False
    assert patch.json()["version"] == 2

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "voiceguard_transcripts_ingested_total" in metrics_resp.text

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_json_batch_atomicity_and_analytics_endpoints(client) -> None:
    # Invalid second item must reject entire batch without partial persistence (Invariant 1)
    bad_batch = client.post(
        "/api/v1/batches",
        json={
            "batch_name": "atomic-reject",
            "sync": True,
            "transcripts": [
                {
                    "industry": "banking",
                    "turns": [{"speaker": "agent", "text": "This call may be recorded."}],
                },
                {
                    "industry": "banking",
                    "turns": [{"speaker": "bad_role", "text": "invalid role"}],
                },
            ],
        },
    )
    assert bad_batch.status_code == 422
    assert client.get("/api/v1/batches").json()["items"] == []

    # Valid JSON batch
    good_batch = client.post(
        "/api/v1/batches",
        json={
            "batch_name": "json-sync-batch",
            "sync": True,
            "transcripts": [
                {
                    "external_call_id": "JB-1",
                    "industry": "banking",
                    "turns": [{"speaker": "agent", "text": "This call may be recorded."}],
                },
                {
                    "external_call_id": "JB-2",
                    "industry": "banking",
                    "turns": [
                        {"speaker": "agent", "text": "This call may be recorded."},
                        {"speaker": "customer", "text": "SSN 123-45-6789."},
                    ],
                },
            ],
        },
    )
    assert good_batch.status_code == 202
    assert good_batch.json()["completed_items"] == 2

    overview = client.get("/api/v1/analytics/overview")
    assert overview.status_code == 200
    assert overview.json()["total_conversations_audited"] == 2

    accuracy = client.get("/api/v1/analytics/accuracy")
    assert accuracy.status_code == 200
    assert accuracy.json()["policy_level_f1"] >= 0.95

    bench = client.get("/api/v1/benchmarks/latest")
    assert bench.status_code == 200
    assert "measured_benchmarks" in bench.json()


def test_worker_pool_failure_dead_letter_and_manual_recovery(client) -> None:
    container = client.app.state.container
    original_eval = container.engine.evaluators["POL-PII-001"]

    class _ExplodingEval:
        def evaluate(self, *_args):
            raise RuntimeError("injected worker failure")

    container.engine.evaluators["POL-PII-001"] = _ExplodingEval()
    try:
        res = client.post(
            "/api/v1/audits?sync=true",
            json={
                "industry": "banking",
                "turns": [{"speaker": "agent", "text": "This call may be recorded."}],
            },
        )
        assert res.status_code == 202
        job_id = res.json()["job_id"]
        # First attempt failed -> wait briefly for worker retry to exhaust max_retries=2
        deadline = time.monotonic() + 5.0
        status_data = None
        while time.monotonic() < deadline:
            status_data = client.get(f"/api/v1/jobs/{job_id}").json()
            if status_data["status"] == "DEAD_LETTER":
                break
            time.sleep(0.05)
        assert status_data is not None
        assert status_data["status"] == "DEAD_LETTER"
        assert "injected worker failure" in (status_data["last_error"] or "")
    finally:
        container.engine.evaluators["POL-PII-001"] = original_eval

    retry_resp = client.post(f"/api/v1/jobs/{job_id}/retry")
    assert retry_resp.status_code == 200

    deadline = time.monotonic() + 5.0
    final_status = None
    while time.monotonic() < deadline:
        final_status = client.get(f"/api/v1/jobs/{job_id}").json()
        if final_status["status"] == "COMPLETED":
            break
        time.sleep(0.05)
    assert final_status is not None
    assert final_status["status"] == "COMPLETED"
    assert final_status["audit_id"] is not None
