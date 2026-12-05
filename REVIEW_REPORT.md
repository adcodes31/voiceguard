# VoiceGuard — Senior Platform Engineering Review Report

**Reviewer Role:** First-Round Yubi Engineering Campus Challenge Panel  
**Scope:** Full source audit (`src/`, `frontend/`, `tests/`, `scripts/`, `docs/`, `Dockerfile`, `pyproject.toml`, `SUBMISSION.md`), concurrency/adversarial verification, benchmark audit, and documentation fact-checking.

---

## 1. Critical Issues (Found & Resolved)

1. **Stale-Lease Worker Race Could Regress a `COMPLETED` Job to `FAILED`/`DEAD_LETTER` (`src/persistence/repository.py`, `src/workers/worker_pool.py`) — FIXED**
   - **Finding:** If Worker A's lease expired and Worker B completed the job (`AuditRecordORM` created, `AuditJobORM.status = 'COMPLETED'`), a late Worker A hitting `IntegrityError` on `audit_records.transcript_id` inside `save_audit_completion()` triggered `WorkerPool.process_job()`'s `except Exception:` block, calling `mark_job_failed()`, which unconditionally overwrote `AuditJobORM.status` from `COMPLETED` back to `FAILED`/`DEAD_LETTER`. Even without `IntegrityError`, a returning duplicate worker double-incremented `metrics.record_audit_success()`.
   - **Resolution:** `save_audit_completion()` now catches `IntegrityError` on duplicate `transcript_id`, resolves the winning `AuditRecordORM`, updates `AuditJobORM` only if `status != 'COMPLETED'`, and returns `(audit_id, created_new)`. `mark_job_failed()` refuses to regress a `COMPLETED` job, and `WorkerPool.process_job()` records metrics only when `created_new` is `True`. Verified by `test_invariant_7_completed_job_cannot_regress_on_stale_worker_failure`.

2. **Concurrent `sync=True` Idempotent Submissions Returned `audit_id=None` (`src/ingestion/service.py`) — FIXED**
   - **Finding:** Caught live during testing (`test_invariant_5_idempotency_duplicate_and_conflict` failed with `len({None, 'aud-...'}) == 2`). When 6 concurrent `sync=True` requests arrived with the same `Idempotency-Key`, the losing threads caught `IntegrityError`, saw `existing_audit_id=None` while Thread A held the `PROCESSING` lease, failed `acquire_job_lease()`, and immediately returned `audit_id: None` (`status: PROCESSING`).
   - **Resolution:** In `submit_transcript(..., sync=True)` on an in-flight replay, if `process_job` returns `None`, the handler now briefly polls `get_job_status()` (up to 2.0s) until the winning worker commits `audit_id`, then returns the full completed audit. Verified across 8 consecutive stress runs + full suite pass.

3. **Async Batch Submission Could Create Orphaned `PROCESSING` Batches Under Queue Saturation (`src/ingestion/service.py`) — FIXED**
   - **Finding:** `submit_batch(..., sync=False)` persisted `BatchJobORM` and all `AuditJobORM(PENDING)` rows *before* pushing to the bounded queue, so queue saturation mid-loop returned `503` while leaving an orphaned partial batch in DB (and retrying created duplicate batches).
   - **Resolution:** Added an upfront capacity check (`queue.size() + len(validated_pairs) > queue.capacity()`) raising `QueueBackpressureError` (`503`) before creating any DB batch/job rows.

---

## 2. Major Issues (Found & Resolved)

1. **KYC Refusal/Question Bypassed Unauthorized Disclosure Rule (`src/safety/state_tracker.py`) — FIXED**
   - **Finding:** Customer replies containing `"dob"`, `"birth"`, or `"address"` (e.g., *"No, I refuse to give my date of birth!"* or *"Why do you need my address?"*) falsely set `verification_completed_turn`, causing a **false negative** on `POL-DIS-001` when the agent disclosed an account balance anyway.
   - **Resolution:** Added `_KYC_REFUSAL_RE` and trailing-`?` exclusion before marking KYC complete. Verified by `test_kyc_refusal_does_not_bypass_unauthorized_disclosure`.

2. **Consent Denial False Positive on `"No problem, please proceed"` & Post-Action Cancellation (`src/safety/state_tracker.py`, `src/safety/evaluators.py`) — FIXED**
   - **Finding:** `_CONSENT_DENIED_RE` matched `"no"` inside `"No problem, please proceed"` before `_CONSENT_GRANTED_RE`, and `MissingConsentEvaluator` checked `consent_denied_turn >= consent_granted_turn` without verifying `consent_denied_turn <= action_turn`.
   - **Resolution:** Excluded `"no problem"`, `"no worries"`, `"no issue"` from denial, added those phrases to grant, and scoped denial check to `<= action_turn`. Verified by `test_spoken_3_digit_cvv_and_no_problem_consent_and_benign_pan`.

3. **Spoken 3-Digit CVV/OTP False Negative & Benign PAN Reference False Positive (`src/ingestion/normalizer.py`, `src/safety/pii_detector.py`) — FIXED**
   - **Finding:** `_deobfuscate_text` ignored spoken sequences shorter than 4 digits (missing `"my cvv is four one eight"`), while `_PAN_RE` (`[A-Z]{5}[0-9]{4}[A-Z]`) hardcoded `benign_context=False` (flagging `"Reference ID ABCDE1234F"`).
   - **Resolution:** Added `_SPOKEN_SECRET_3DIGIT_RE` for 3–6 spoken digits following `cvv/cvc/pin/otp`, and added `_BENIGN_ID_CONTEXT_RE` check to PAN matching.

4. **Non-JSON 500s on Unhandled Exceptions & `201` on Failed Sync Audits (`src/api/app.py`, `src/api/routes/audits.py`) — FIXED**
   - **Finding:** `docs/INVARIANTS.md` claimed structured JSON errors everywhere, yet `RequestValidationError` and unexpected `Exception` lacked custom handlers, and `POST /api/v1/audits?sync=true` returned `201 Created` even when inline execution failed (`audit_id=None`).
   - **Resolution:** Added `request_validation_handler` (`422`) and `unhandled_exception_handler` (`500` structured JSON), and returned `202 Accepted` when sync execution leaves a retryable/dead-letter job without a created audit.

5. **Contradictory Documentation & Unused Dependency (`docs/ARCHITECTURE.md`, `pyproject.toml`) — FIXED**
   - **Finding:** `docs/ARCHITECTURE.md` claimed evidence redaction was enabled by default under `redact_sensitive_evidence` and mentioned `429/503` backpressure, whereas code uses `REDACT_EVIDENCE_DEFAULT=false` and `503`. `pyproject.toml` listed unused `pyyaml==6.0.3`.
   - **Resolution:** Corrected `docs/ARCHITECTURE.md` and removed `pyyaml` from `pyproject.toml`.

6. **Docker Compose `/app/data` Volume Permission Failure (`Dockerfile`) — FIXED**
   - **Finding:** `docker-compose.yml` mounts `voiceguard_data:/app/data` with `DATABASE_URL=sqlite:////app/data/voiceguard.db`. Because `/app/data` did not exist before `chown -R voiceguard:voiceguard /app`, Docker created it owned by `root`, causing `sqlite3.OperationalError: unable to open database file` for non-root `USER voiceguard`.
   - **Resolution:** Added `mkdir -p /app/data` before `chown` in `Dockerfile`, rebuilt, and verified `docker compose up --build` (`STATUS: healthy`, `/api/v1/health` -> `ok`, `/` -> `200`).

---

## 3. Minor Issues & Remaining Gaps

1. **CORS Wildcard:** `src/api/app.py` configures `allow_origins=["*"]`; acceptable for local demo, should be restricted via `CORS_ORIGINS` env var in production.
2. **Ephemeral vs. Persistent Metrics:** `MetricsCollector` stores counters/histogram in memory per process; restarts reset `/metrics` counters (though `AnalyticsService.get_overview()` falls back to persisted `processing_ms` for latency stats).
3. **Module-Level `app = create_app()`:** Importing `src.api.app` instantiates `AppContainer` with default `Settings.from_env()` before ASGI lifespan runs.

---

## 4. Missing Features (Out-of-Scope / Future Production Work)

1. **Authentication & RBAC / Multi-Tenancy:** No JWT/API-key auth or `tenant_id` row-level isolation on endpoints or policies.
2. **Alembic Schema Migrations:** Tables are created via `Base.metadata.create_all()`; production PostgreSQL deployments need versioned Alembic migrations.
3. **Live External LLM Judge Adapter:** `LLMJudgeProtocol` ships with `NullLLMJudge` and `HeuristicAdvisoryJudge` (by design for offline determinism); no HTTP adapter for OpenAI/Gemini is included.
4. **International Phone Formats:** `_PHONE_RE` matches North American 10-digit formats (`(xxx) xxx-xxxx`), not `+91` or E.164 international phone numbers without separators.

---

## 5. Test & Lint Verification

- **Prior Failure Found & Fixed:** `test_invariant_5_idempotency_duplicate_and_conflict` failed intermittently (`{None, 'aud-...'}`) under concurrent `sync=True` requests; fixed and verified with 8 consecutive stress runs.
- **Final Test Run (`.\.venv\Scripts\python.exe -m pytest tests/ -v --tb=short`):** **44 passed, 0 warnings in 11.28s** (`0` failed, `0` skipped) after pinning compatible `fastapi==0.128.0`, `starlette==0.50.0`, and `anyio==4.11.0`.
- **Linter (`.\.venv\Scripts\python.exe -m ruff check src/ tests/ scripts/`):** **All checks passed** (`0` errors).
- **One-Command Execution & Live Smoke Check:** Verified `.\.venv\Scripts\python.exe -m scripts.run_platform` serving API + React UI (`200 OK` on `/`, `/api/v1/health`, `/metrics`, and live split-card audit).
- **`SUBMISSION.md` Word Count:** Checked via PowerShell word split — **780 words** (strictly within the 800-word limit).

---

## 6. Performance Bottlenecks & Benchmark Audit

Measured via `.\.venv\Scripts\python.exe -m scripts.run_benchmark` (`datasets/benchmark_report.json`, Python 3.14.0, Windows 11, 16-core CPU):

| Workload | Throughput | Avg / P50 / P95 / P99 Latency | Notes |
|----------|-----------|-------------------------------|-------|
| **Engine Only (200 conv, 1 thread)** | `811.04 conv/s` | `1.23 / 1.07 / 2.15 / 5.44 ms` | `+0.04 MB` RSS, `0%` errors |
| **Engine Only (1,000 conv, 4 threads)** | `109.29 conv/s` | `34.49 / 2.68 / 158.03 / 503.57 ms` | Python GIL + host CPU contention (`22.5%` CPU sampled) |
| **E2E SQLite WAL + 4 Workers (250 conv)** | `35.25 conv/s` | `5.23 / 2.89 / 10.57 / 66.30 ms` | `250/250` completed, `0` failed |
| **Labelled Accuracy (140 synthetic cases)** | — | — | Precision `1.0`, Recall `1.0`, F1 `1.0` (`TP=80, TN=60`) |

**Key Bottlenecks & Caveats:**
1. **SQLite Write Lock:** SQLite serializes concurrent writes (`35.25 conv/s` E2E vs `811.04 conv/s` CPU-only). Sustained 100k/day target is `1.157 conv/s` (`11.574` at 10x peak), giving `30.46x` sustained (`3.05x` peak) local SQLite headroom as a **projection**, not multi-node production proof.
2. **Python GIL:** Multi-threading CPU-bound regex work inside one process suffers GIL contention; production scaling requires multi-process workers + Redis + PostgreSQL.
3. **Synthetic Accuracy Scope:** `1.0` F1 is measured on 140 synthetic cases derived from 14 archetypes and does not prove recall on noisy real-world ASR transcripts.

---

## 7. Recommended Next Fixes (Post-Challenge Production Roadmap)

1. Add Alembic migrations and PostgreSQL integration tests (`testcontainers` / CI Postgres service) exercising `SKIP LOCKED` or multi-process lease contention.
2. Add API-key/JWT auth middleware, `tenant_id` scoping, and configurable `CORS_ORIGINS`.
3. Expand `_PHONE_RE` for E.164 international phone numbers and calibrate evaluators against human-labelled ASR call recordings.
