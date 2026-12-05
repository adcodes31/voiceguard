# VoiceGuard Architecture & Design Specification

## 1. System Overview
VoiceGuard is an autonomous voice-agent safety, compliance, and invariant verification platform engineered to audit high-volume conversational transcripts (target scale: 100,000 daily calls / ~1.16 avg calls/sec, ~10–15 calls/sec peak bursts) with deterministic policy enforcement, explainable evidence, and durable job processing.

## 2. Layered Modular Architecture
```
[Client / Batch Uploader / Webhook]
              │
              ▼
   [1. API Gateway (FastAPI)]
              │
              ▼
   [2. Input Validation & Normalization] ──(Invalid -> 422, never enters engine)
              │
              ▼
   [3. Ingestion Service (Idempotency Check + DB Transaction)]
        ├── Duplicate key + identical payload -> return existing Audit/Job
        ├── Duplicate key + different payload -> 409 Conflict
        └── New -> commit Transcript + AuditJob(PENDING) -> enqueue JobID
              │
              ▼
   [4. Bounded Queue + Worker Pool + Lease Sweeper]
        ├── InMemoryBoundedQueue (local) / RedisJobQueue (distributed)
        ├── Atomic lease claim (UPDATE ... WHERE status IN ('PENDING','RETRY'))
        └── Stale lease recovery & Dead-Letter Queue (DEAD_LETTER)
              │
              ▼
   [5. Safety Verification Engine]
        ├── Conversation State Tracker (consent, verification, refusal state)
        ├── Contextual PII & Financial Detector (Luhn, Verhoeff/struct, de-obfuscation)
        ├── Policy Evaluator Registry (8 core categories, configurable parameters)
        └── Optional LLMJudge Interface (NullLLMJudge by default, zero external API calls)
              │
              ▼
   [6. Deterministic Risk Scoring Engine]
        └── Bounded [0.0, 100.0] score + breakdown + tier
              │
              ▼
   [7. Persistence & Audit Trail (SQLAlchemy -> SQLite WAL / PostgreSQL)]
        └── Immutable AuditRecord + AuditFindings + AuditEvents
              │
              ▼
   [8. Analytics, Observability (/metrics, JSON logs), Benchmarks & React UI]
```

## 3. Core Failure Scenarios & Mitigations
1. **Worker crash mid-audit**: Mitigated by durable `audit_jobs` persistence before queue push + lease expiration (`lease_expires_at`) + background/startup recovery sweeper that re-queues expired `PROCESSING` jobs or moves exhausted jobs to `DEAD_LETTER`.
2. **Duplicate webhook / client retry storms**: Mitigated by `UNIQUE(idempotency_key)` database constraint + canonical `payload_hash` comparison inside an atomic DB transaction.
3. **Concurrent updates to same job**: Mitigated by conditional atomic job claim (`UPDATE audit_jobs SET status='PROCESSING', ... WHERE id=:id AND status='PENDING'`), `UNIQUE(transcript_id)` on `audit_records`, and SQLite `WAL` + `busy_timeout` (or PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` in multi-worker mode).
4. **Queue overload / memory exhaustion under burst**: Mitigated by bounded queue capacity (`QUEUE_MAX_SIZE`) returning `503` backpressure cleanly while durable `PENDING` DB jobs can still be drained safely, plus upfront capacity checks on async batches.
5. **ReDoS / adversarial payloads**: Mitigated by bounded input size (`MAX_TRANSCRIPT_CHARS`, `MAX_TURNS`), linear-time regexes without catastrophic backtracking, and strict schema validation.

## 4. Security Risks & Controls
- **Prompt Injection in Transcripts**: Evaluated as data; prompt-injection patterns are detected and checked against agent refusal/compliance rather than executed. No default LLM call means zero prompt-injection execution risk in the deterministic core.
- **PII in Logs & API Responses**: Structured logs never dump full raw transcripts; evidence excerpts can redact sensitive values by setting `REDACT_EVIDENCE_DEFAULT=true` (defaults to `false` for local demo inspection) while preserving cryptographic hashes and character spans for auditability.
- **No Hardcoded Secrets**: All configuration loaded from environment variables (`.env.example` documented).
- **Input Sanitization**: Rejects null bytes, malformed JSON/CSV, invalid roles, and oversized payloads before evaluation.
