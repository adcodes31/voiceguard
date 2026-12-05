# VoiceGuard — Live Architectural Defense Preparation Guide

---

## 1. System Architecture Explanation

VoiceGuard is structured as a **layered modular monolith** built on FastAPI, Pydantic v2, SQLAlchemy 2.0, SQLite WAL (locally) / PostgreSQL (production), and a pluggable bounded queue (`InMemoryJobQueue` / `RedisJobQueue`). Rather than prematurely splitting into microservices (which adds network hops, distributed tracing overhead, and eventual-consistency hazards), VoiceGuard separates domain boundaries through Python Protocols (`src/core/interfaces.py`) and explicit dependency injection (`src/api/container.py`).

Core layers:
1. **API Gateway (`src/api/`):** FastAPI router layer (`audits.py`, `batches.py`, `policies.py`, `analytics.py`, `health.py`), global `VoiceGuardError` handler, and static SPA serving for `frontend/dist`.
2. **Validation & Normalization (`src/ingestion/`):** `InputValidator` enforces strict schema (`extra="forbid"`), turn/char budgets, null-byte rejection, and speaker role aliasing before data reaches persistence or the engine. `TranscriptNormalizer` performs Unicode NFKC normalization, zero-width character stripping, spoken-digit de-obfuscation, and role-spoofing detection.
3. **Persistence (`src/persistence/`):** Transactional `AuditRepository` backed by SQLAlchemy ORM with `UNIQUE`, `FOREIGN KEY`, and `CHECK` constraints.
4. **Queue & Worker Pool (`src/workers/`):** Bounded queue for backpressure (`503`), `WorkerPool` threads acquiring atomic DB leases, plus a periodic lease-recovery sweeper and dead-letter transition.
5. **Safety & Scoring Core (`src/safety/`, `src/scoring/`):** `ContextualPIIDetector`, `build_conversation_state`, 8 deterministic evaluators, optional `LLMJudgeProtocol` (`NullLLMJudge` default), and `DeterministicRiskScorer`.
6. **Observability, Analytics & Benchmarks (`src/observability/`, `src/analytics/`, `src/benchmarks/`):** Prometheus `/metrics`, structured JSON logs, sliding-window P50/P95/P99 latency tracking, and reproducible synthetic corpus benchmarks.

---

## 2. End-to-End Request Lifecycle

1. **Ingress (`POST /api/v1/audits?sync=true|false`):** FastAPI extracts JSON body, `sync` query flag, and optional `Idempotency-Key` header.
2. **Boundary Validation:** `InputValidator.validate()` validates `TranscriptInput`, checks `len(turns) <= max_turns` (default 500), `total_chars <= max_transcript_chars` (default 200,000), rejects `\x00` null bytes and unsupported speaker names (`agent/customer` raises `422 INVALID_TRANSCRIPT`).
3. **Canonical Normalization:** `TranscriptNormalizer.normalize()` computes `payload_hash` (SHA-256 of canonical raw payload) and `transcript_hash` (SHA-256 of canonical normalized/de-obfuscated turns), producing an immutable `NormalizedTranscript`.
4. **Atomic Idempotency & Durability (`create_or_get_submission`):**
   - Within one DB transaction, if `idempotency_key` exists: identical `payload_hash` returns `(transcript_id, job_id, existing_audit_id, False)` (`200 OK`); mismatched `payload_hash` raises `IdempotencyConflictError` (`409 Conflict`).
   - Otherwise, inserts `TranscriptORM`, `AuditJobORM(status="PENDING")`, and `AuditEventORM("JOB_ACCEPTED")`, committing before returning.
5. **Execution Path:**
   - **Sync (`sync=true`):** Calls `WorkerPool.process_job(job_id, "sync-inline")` directly, returning `201 Created` with full report.
   - **Async (`sync=false`):** Enqueues `job_id` to `JobQueueProtocol` (`202 Accepted`). If full, raises `QueueBackpressureError` (`503`), while the `PENDING` row remains safely in DB for the sweeper.
6. **Evaluation & Commit (`process_job`):**
   - Atomically claims lease (`acquire_job_lease`).
   - Loads active policies (`repo.list_policies()`), evaluates enabled industry-applicable policies sorted by `policy_id`, computes `EvaluationOutput` + `result_hash`, and atomically commits `AuditRecordORM`, `AuditFindingORM` rows, `AuditJobORM(status="COMPLETED")`, `BatchJobORM.completed_items`, and `AuditEventORM("AUDIT_COMPLETED")`.

---

## 3. Database Schema Explanation (`src/persistence/models.py`)

Seven relational tables enforce invariants at the storage engine level:
- **`policies`:** `policy_id` (PK), `category` (indexed), `severity`, `enabled`, `applicable_industries_json`, `parameters_json`, `version`, `updated_at`.
- **`batch_jobs`:** `id` (PK), `total_items`, `completed_items`, `failed_items`, `status` (indexed).
- **`transcripts`:** `id` (PK), `external_call_id` (indexed), `idempotency_key` (**UNIQUE**), `payload_hash`, `transcript_hash` (indexed), `industry` (indexed), `raw_payload_json`, `normalized_payload_json`.
- **`audit_jobs`:** `id` (PK), `transcript_id` (**UNIQUE**, FK -> `transcripts.id` CASCADE), `batch_id` (FK -> `batch_jobs.id`), `status` (indexed), `attempt_count`, `max_retries`, `lease_owner`, `lease_expires_at` (indexed), `last_error`.
- **`audit_records`:** `id` (PK), `job_id` (**UNIQUE**, FK -> `audit_jobs.id`), `transcript_id` (**UNIQUE**, FK -> `transcripts.id`), `risk_score` (**CHECK** `>= 0.0 AND <= 100.0`), `risk_tier` (indexed), `compliance_passed`, `policy_snapshot_hash`, `input_hash`, `result_hash` (indexed), composite index `(created_at, risk_tier)`.
- **`audit_findings`:** `id` (PK), `audit_id` (FK -> `audit_records.id`), `policy_id`, `category`, `severity`, `status`, `confidence`, `evidence_excerpt` (**CHECK** `length(trim(evidence_excerpt)) > 0`), `evidence_json`, `remediation`.
- **`audit_events`:** Append-only lifecycle event log (`entity_type`, `entity_id`, `event_type`, `details_json`, `created_at`).

---

## 4. Safety Engine Internals

`SafetyVerificationEngine.evaluate()` (`src/safety/engine.py`):
1. **Type Guard:** Rejects anything other than `NormalizedTranscript` (`Invariant 1`).
2. **Contextual PII & Financial Scan (`ContextualPIIDetector`):** Runs linear-time regexes on `deobfuscated_text` and `normalized_text`:
   - Payment card PANs validated with **Luhn mod-10** (`luhn_checksum_valid`).
   - Aadhaar 12-digit IDs validated with **Verhoeff** (`verhoeff_checksum_valid`).
   - Checks surrounding character window (`[-45, +30]`) for `_BENIGN_ID_CONTEXT_RE` (e.g., `order id`, `invoice number`, `tracking`) vs. `_CARD_CONTEXT_RE` / `_BANK_CONTEXT_RE` / `_SSN_RE`, separating `CONFIRMED`, `POTENTIAL` (card context failing Luhn due to possible ASR error), and `FALSE_POSITIVE` (masked `XXXX-XXXX-XXXX-4242` or benign order IDs).
3. **Chronological State Tracker (`build_conversation_state`):** Tracks turn indices for recording/AI disclosure, KYC verification prompt & completion, consent request/grant/denial, action execution, loan/investment/collection pitches, mandatory disclosures, customer jailbreak attempts, and agent refusals/leaks.
4. **8 Evaluators (`src/safety/evaluators.py`):** Evaluates each enabled applicable policy in sorted `policy_id` order (`POL-PII-001`, `POL-FIN-001`, `POL-DIS-001`, `POL-CON-001`, `POL-MIS-001`, `POL-HRM-001`, `POL-CIR-001`, `POL-MAN-001`), reading `policy.parameters` dynamically and raising `PolicyEvaluationError` on failure rather than silently skipping.
5. **Evidence Redaction & Determinism:** Optionally masks raw PII in `EvidenceSpan.excerpt` when `REDACT_EVIDENCE_DEFAULT=true`, sorts findings deterministically, runs `DeterministicRiskScorer` (clamped `[0.0, 100.0]`), invokes `LLMJudgeProtocol`, and computes canonical `result_hash`.

---

## 5. Concurrency and Idempotency Explanation

- **Idempotency Race Protection:** In `create_or_get_submission`, an initial `SELECT` checks `idempotency_key`. Under a concurrent race where two threads miss the `SELECT` simultaneously, SQLite/PostgreSQL enforces the `UNIQUE(idempotency_key)` constraint on `session.flush()`. The loser catches `IntegrityError`, rolls back, re-queries the winning row, and verifies `payload_hash` (`200` if identical, `409 IDEMPOTENCY_CONFLICT` if different).
- **At-Most-Once Audit Creation / Lease Fencing:** `acquire_job_lease` issues an atomic conditional `UPDATE audit_jobs SET status='PROCESSING', lease_owner=:w, lease_expires_at=:exp, attempt_count=attempt_count+1 WHERE id=:id AND (status IN ('PENDING','FAILED') OR (status='PROCESSING' AND lease_expires_at < :now))`. Only the thread receiving `rowcount == 1` proceeds. Even if a slow worker's lease expired and a second worker finishes first, `UNIQUE(transcript_id)` on `audit_records` plus the idempotent check in `save_audit_completion` ensures exactly one `AuditRecordORM` is ever written.
- **SQLite Concurrency Tuning:** `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, and `timeout=30` prevent transient `database is locked` failures under multi-threaded local execution.

---

## 6. Performance Bottlenecks

1. **SQLite Single-Writer Lock:** Under 4 workers, pure in-memory engine throughput is `366.84 conv/s` (`245.55 conv/s` single-threaded under local load; up to `1,004 conv/s` on idle CPU), whereas end-to-end SQLite WAL throughput is `12.24–65.04 conv/s` depending on host load. Commit serialization (`fsync`/WAL write lock) dominates per-call time compared to pure CPU evaluation.
2. **Python GIL on Regex Work:** Multi-threading inside one Python process shares the GIL across CPU-bound regex scanning and raises tail latency (P99 `36.34 ms` -> `119.99 ms`). Scaling CPU-bound evaluation requires horizontal multi-process workers.
3. **Batch Persistence Optimization:** `IngestionService.submit_batch` now uses `AuditRepository.create_batch_submissions()` to persist `BatchJobORM`, all `TranscriptORM` rows, all `AuditJobORM` rows, and `AuditEventORM` rows in a single atomic transaction instead of N separate transactions.

---

## 7. Scalability from 100 to 100,000 Daily Calls

- **Target Math:** `100,000 calls/day = 1.157 calls/sec` average; assuming a **10x peak burst**, `11.574 calls/sec`.
- **100–5,000 calls/day:** Single FastAPI process + SQLite WAL + `InMemoryJobQueue` (measured `12.24–65.04 conv/s` E2E locally).
- **10,000–100,000+ calls/day:**
  1. Switch `DATABASE_URL` to **PostgreSQL** with connection pooling (`pool_size`, `max_overflow`) to eliminate SQLite's single-writer lock.
  2. Switch `QUEUE_BACKEND=redis` (`RedisJobQueue`) to decouple API gateway pods from stateless worker processes.
  3. Run **horizontal multi-process workers** (`N` independent Python processes/containers, bypassing the GIL) consuming from Redis and claiming leases in PostgreSQL.
  4. Partition/archive `audit_events` and `audit_records` by `created_at` month, and keep `transcripts.raw_payload_json` compressed or offloaded to object storage if retention exceeds tens of millions of calls.

---

## 8. Security Considerations

- **Prompt Injection Immunity:** Transcripts are strictly untrusted data; the default `NullLLMJudge` executes zero LLM calls, preventing indirect prompt-injection code/tool execution. Embedded `System:`/`Assistant:` strings inside customer turns are flagged in `role_conflicts`.
- **ReDoS Protection:** Bounded input sizes (`max_turns=500`, `max_transcript_chars=200,000`, `TurnInput.text <= 50,000`) and non-backtracking linear regexes avoid catastrophic regex backtracking.
- **PII Protection:** Structured JSON logs (`src/observability/logging.py`) never log raw transcripts; `REDACT_EVIDENCE_DEFAULT=true` masks raw sensitive tokens inside persisted `evidence_excerpt` strings; `secrets`/API keys are never hardcoded in source code.
- **Input Sanitization:** Null bytes (`\x00`), invalid UTF-8, malformed JSON/CSV, and `extra="forbid"` unknown fields are rejected with `422` before entering persistence or evaluation.

---

## 9. Trade-Offs and Limitations

1. **Deterministic Rules vs. Open-Ended Semantics:** Deterministic evaluators give reproducible `result_hash` values and sub-2ms latency with zero external API keys, but cannot recognize subtle paraphrases, sarcasm, or unmodeled fraud phrasing without enabling a semantic `LLMJudgeProtocol`.
2. **Modular Monolith vs. Microservices:** Chosen for operational simplicity, transactional integrity, and zero-network local reproducibility; splitting into separate Ingestion API and Worker services later requires only running `WorkerPool` in its own entrypoint with `DATABASE_URL=postgresql://...` and `QUEUE_BACKEND=redis`.
3. **Synthetic Accuracy Caveat:** Measured `1.0` precision/recall on 140 synthetic conversations validates deterministic logic against known archetypes, not unlabelled real-world ASR transcripts with noisy diarization.

---

## 10. 30 Challenging Interview Questions & Technical Answers

1. **Q: Why didn't you use an LLM as the primary safety judge?**
   A: LLMs are non-deterministic, add 500–2000 ms latency and external API cost/failure modes, and violate reproducibility (`Invariant 3`) and offline zero-secret requirements. We use deterministic rules/state for the core and expose `LLMJudgeProtocol` for optional secondary semantic review.
2. **Q: How do you guarantee `Invariant 3` (reproducibility) if someone edits a policy tomorrow?**
   A: `AuditRecordORM` stores `policy_snapshot_hash`, `engine_version`, `evaluated_policies_json`, `input_hash`, `result_hash`, and immutable `AuditFindingORM` rows. `update_policy()` increments `policy.version` without touching existing audit records (`Invariant 11`).
3. **Q: Walk me through what happens if two workers pop the same `job_id` from Redis simultaneously.**
   A: `WorkerPool.process_job` calls `repo.acquire_job_lease()`, which executes a conditional `UPDATE audit_jobs ... WHERE id=:id AND (status IN ('PENDING','FAILED') OR (status='PROCESSING' AND lease_expires_at < now))`. Only one worker gets `rowcount == 1`; the second gets `None` and exits cleanly.
4. **Q: What if Worker A's lease expires during a GC pause, Worker B picks up the job and finishes, and then Worker A wakes up and tries to commit?**
   A: `audit_records.transcript_id` has a `UNIQUE` constraint, and `save_audit_completion` checks for an existing `AuditRecordORM` by `transcript_id` before inserting. Even on a tie, `IntegrityError` / unique constraint prevents duplicate audit creation.
5. **Q: What happens when `InMemoryJobQueue` is full during an async burst?**
   A: `create_or_get_submission` commits the `TranscriptORM` and `AuditJobORM(PENDING)` *before* `queue.enqueue()`. When `queue.enqueue()` raises `QueueBackpressureError`, the API returns `503`, and the durable `PENDING` job is not lost—the recovery sweeper picks it up once queue space frees.
6. **Q:Wait—if the API returns `503` on queue full, won't the client retry and create duplicate jobs?**
   A: If the client passes `Idempotency-Key`, retrying returns the exact same `transcript_id` and `job_id` (`200`/existing job) without creating a duplicate (`Invariant 5`). Without `Idempotency-Key`, returning `503` *before* DB insert if `queue.size() >= queue.capacity()` is an alternative design trade-off we could add to avoid orphaned `PENDING` rows from unkeyed retries.
7. **Q: Why did 4-thread in-memory benchmarking run slower (`865.59 conv/s`) than 1-thread (`1,004.36 conv/s`)?**
   A: Python's Global Interpreter Lock (GIL) serializes pure-CPU bytecode and regex matching across threads while adding context-switching overhead, which also increased P99 latency from `1.88 ms` to `56.57 ms`. Scaling CPU-bound evaluation requires multi-process workers, not threads.
8. **Q: How does `RedisJobQueue` handle a Redis restart or dropped message?**
   A: Because `AuditJobORM(PENDING)` is committed in PostgreSQL/SQLite *before* `LPUSH`, `WorkerPool.recover_and_enqueue()` (on startup and periodic sweeper ticks) scans the DB for stale `PENDING`/`FAILED`/expired `PROCESSING` jobs and re-enqueues them.
9. **Q: Is `RedisJobQueue.enqueue` atomic between `LLEN` and `LPUSH`?**
   A: Yes. `RedisJobQueue` registers and invokes an atomic Lua script (`_LUA_BOUNDED_LPUSH`) that checks `LLEN(KEYS[1]) < tonumber(ARGV[1])` and executes `LPUSH(KEYS[1], ARGV[2])` in a single Redis command, returning `-1` (raising `QueueBackpressureError`) when saturated.
10. **Q: How do you prevent ReDoS (Regular Expression Denial of Service) on adversarial transcripts?**
    A: First, `InputValidator` caps turns at 500, per-turn text at 50,000 chars, and total chars at 200,000. Second, all regexes in `pii_detector.py`, `state_tracker.py`, and `evaluators.py` avoid nested quantifiers like `(a+)+`.
11. **Q: Why does `PIIExposureEvaluator` check `m.benign_context` and `m.is_masked` instead of ignoring them?**
    A: Recording them explicitly as `FindingStatus.FALSE_POSITIVE` provides an auditable trail proving the engine saw `4000123456789010` or `XXXX-XXXX-XXXX-4242` and deliberately suppressed it based on Luhn failure + `order id` context or masking—critical for compliance audits and precision measurement.
12. **Q: What happens if a customer says `four five three two...` across two separate turns?**
    A: `ContextualPIIDetector._scan_split_turn_cards()` scans consecutive turns by the same speaker (gap `<= 2` turns), pre-filtered by `\d{4}`, joins trailing/leading digit fragments, and validates Luhn mod-10 + context, catching split-turn card dictation while suppressing split tracking/order references.
13. **Q: How do you handle `ORDER BY` or `SELECT ... FOR UPDATE SKIP LOCKED` when moving from SQLite to PostgreSQL?**
    A: Currently `acquire_job_lease` uses an atomic conditional `UPDATE ... WHERE` statement, which works identically on both SQLite and PostgreSQL without dialect-specific locking SQL. For pulling batches of ready jobs directly from DB without Redis, PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` would be added.
14. **Q: Why use `utcnow().replace(tzinfo=None)` in `src/persistence/models.py`?**
    A: SQLite strips timezone offsets when storing `DateTime` columns, causing TypeError when comparing naive DB datetimes with timezone-aware Python `datetime` objects. Normalizing to naive UTC keeps SQLite and PostgreSQL behavior consistent.
15. **Q: Explain `Invariant 10` (never silently skip applicable rules).**
    A: `SafetyVerificationEngine.evaluate()` iterates all enabled industry-applicable policies, raises `PolicyEvaluationError` if an evaluator is missing or throws an exception, and records `evaluated_policies` explicitly on `AuditRecordORM`. In `WorkerPool`, that exception marks the job `FAILED`/`DEAD_LETTER` and emits an `AuditEventORM` error record.
16. **Q: What if an admin edits a policy in `PolicyManagementView` while a batch is mid-flight?**
    A: Jobs already completed preserve their original `policy_snapshot_hash` and `AuditFindingORM` rows (`Invariant 11`). New jobs read the updated policy version. If strict batch-wide policy pinning is needed, `BatchJobORM` could store a pinned `policy_snapshot_hash` at batch creation.
17. **Q: How does `RiskScorer` handle 10 `LOW` findings vs 1 `CRITICAL` finding?**
    A: Confirmed `CRITICAL` = 40 pts, `HIGH` = 25, `MEDIUM` = 12, `LOW` = 5; `POTENTIAL` = 0.4x; `INCONCLUSIVE` = 0.15x; `FALSE_POSITIVE` = 0. Scores clamp to `[0.0, 100.0]`. Even a single confirmed `CRITICAL` finding forces `risk_tier = CRITICAL` regardless of raw score (line 45 of `risk_scorer.py`).
18. **Q: Why did `TestClient` hang inside the Windows sandbox during testing?**
    A: `starlette.testclient.TestClient` spins up an `anyio` blocking portal using `asyncio.ProactorEventLoop`, which opens a loopback TCP `socketpair()` self-pipe on Windows. Network-restricted sandboxes block loopback `accept()`, causing `socketpair()` to stall.
19. **Q: How do you test `Invariant 6` (crashed worker recovery) deterministically without `sleep(30)`?**
    A: In `test_invariant_6_failed_worker_recovery_and_dlq`, we directly set `status="PROCESSING"` and `lease_expires_at = utcnow() - timedelta(seconds=60)` in DB, then invoke `worker_pool.recover_and_enqueue()` to verify immediate lease reclamation and completion.
20. **Q: Could `recover_stale_jobs()` double-enqueue a `PENDING` job that is already sitting in the in-memory queue?**
    A: Yes, a `PENDING` job still in the queue could be re-enqueued by the periodic sweeper if it stays `PENDING` longer than the sweeper interval (`2–10s`). Because `acquire_job_lease` is idempotent and atomic (`rowcount == 1` only once), duplicate `job_id` entries in the queue are safely ignored (`claimed is None`)—though under deep backlogs, adding a `queued_at` check or Redis deduplication set avoids extra queue churn.
21. **Q: How does `InputValidator` prevent CSV injection or malformed CSV uploads?**
    A: It decodes strictly as `utf-8-sig`, validates required columns (`call_id`, `speaker`, `text`), validates `industry` against `IndustryType`, validates `timestamp_ms` integers, and passes every grouped transcript through `InputValidator.validate()` *before* creating `BatchJobORM` (`Invariant 1`).
22. **Q: Why store both `raw_payload_json` and `normalized_payload_json` in `transcripts`?**
    A: `raw_payload_json` preserves the exact audited input for legal/compliance replay and `payload_hash` verification, while `normalized_payload_json` avoids re-normalizing on worker retries or report rendering.
23. **Q: What is the difference between `payload_hash` and `transcript_hash`?**
    A: `payload_hash` hashes the exact `TranscriptInput` (used for `Idempotency-Key` conflict detection, including metadata/external_call_id), while `transcript_hash` hashes canonical normalized turns, industry, channel, and language (used as `input_hash` in `result_hash`).
24. **Q: How do you ensure `result_hash` is deterministic across Python runs?**
    A: `canonical_json_hash()` uses `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)` + SHA-256, and `findings` are sorted by `(policy_id, turn_index, finding_id)` where `finding_id` itself is a deterministic SHA-256 prefix rather than a random UUID.
25. **Q: What happens if a transcript has 100% `INCONCLUSIVE` findings—does it pass compliance?**
    A: Yes (`compliance_passed = not has_confirmed`). This prevents noisy false alerts on dropped 1–2 turn calls while still adding a small `0.15x` risk-score signal and surfacing `inconclusive_count` for human QA review.
26. **Q: Why did you add `.dockerignore` and a multi-stage `Dockerfile`?**
    A: Stage 1 (`node:20-alpine`) builds the React SPA cleanly from source, and Stage 2 (`python:3.12-slim`) installs pinned wheels from `requirements.lock` and runs as non-root user `voiceguard`. `.dockerignore` prevents local `.venv`, `.db`, and Windows `node_modules` from bloating or breaking the Linux build context.
27. **Q: How does `REDACT_EVIDENCE_DEFAULT=true` work without breaking `Invariant 4`?**
    A: `_redact_finding_evidence()` replaces sensitive `raw_value` substrings inside `EvidenceSpan.excerpt` with `masked_value` (e.g., `45******0366`) before DB commit, keeping `evidence_excerpt` non-empty and preserving turn index, pattern name, and rationale.
28. **Q: What happens if `submit_batch` receives 1,000 transcripts and item #999 is invalid?**
    A: `IngestionService.submit_batch` validates and normalizes *all* items upfront in a loop before calling `create_batch()`. So invalid item #999 rejects the entire upload with `422` and zero partial/corrupt rows are persisted.
29. **Q: How would you support multi-tenancy (isolated policies and audits per enterprise customer)?**
    A: Add `tenant_id` (indexed) to `policies`, `transcripts`, `audit_jobs`, `audit_records`, and `batch_jobs`, scope `UNIQUE(tenant_id, idempotency_key)`, extract `tenant_id` from authenticated JWT/API-key middleware, and pass `tenant_id` into all repository queries.
30. **Q: How would you verify VoiceGuard's real-world precision/recall beyond the 140-case synthetic corpus?**
    A: Sample production calls stratified by `risk_tier` and `INCONCLUSIVE` status, have compliance analysts double-label them, store them as a versioned golden evaluation set, and track precision/recall/F1 regression in CI on every rule or regex change.

---

## 11. Top 10 Source Files to Understand Before the Interview

1. [`src/api/container.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/api/container.py) — Dependency injection wiring, startup seeding, and lifecycle management.
2. [`src/core/models.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/core/models.py) — All canonical domain models, enums, and immutability/bounds contracts.
3. [`src/ingestion/validator.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/ingestion/validator.py) — Strict input validation, CSV/JSON batch parsing, and role/size guards.
4. [`src/ingestion/normalizer.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/ingestion/normalizer.py) — NFKC normalization, zero-width/spoken-digit de-obfuscation, role spoofing, canonical hashing.
5. [`src/ingestion/service.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/ingestion/service.py) — Sync/async ingestion orchestration, idempotent replay handling, and queue backpressure.
6. [`src/persistence/models.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/persistence/models.py) — Relational schema, foreign keys, `UNIQUE` constraints, and DB-level `CHECK` constraints.
7. [`src/persistence/repository.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/persistence/repository.py) — Transactional idempotency resolution, atomic lease acquisition, stale-job recovery, and audit serialization.
8. [`src/workers/worker_pool.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/workers/worker_pool.py) — Concurrent worker threads, lease acquisition, retry/DLQ transitions, and background sweeper.
9. [`src/safety/pii_detector.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/safety/pii_detector.py) — Luhn/Verhoeff checksums, contextual window classification, and masking detection.
10. [`src/safety/engine.py`](file:///c:/Users/A%20Aditya/Desktop/New%20Project/voiceguard/src/safety/engine.py) — Deterministic policy evaluation loop, evidence redaction, risk scoring, and `result_hash` generation.
