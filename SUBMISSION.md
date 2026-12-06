# VoiceGuard — Yubi Engineering Campus Challenge Submission

- **Candidate Name:** AMURU ADITYA
- **Institution & Roll Identifier:** Vellore Institute of Technology – Andhra Pradesh (VIT-AP) | 23BCE20294
- **Track:** Problem 4 — AI Voice Agent Safety & Invariant Verification
- **Repository:** https://github.com/adcodes31/voiceguard | **Code Commit SHA:** `e90f821`

## 1. Problem Definition
Financial enterprises running autonomous voice agents at 100,000 calls/day (~1.16 sustained calls/sec; ~11.6 calls/sec at 10x peak) require continuous safety verification. Unaudited agents risk leaking payment cards, CVVs, or SSNs/Aadhaar/PANs, disclosing account balances before KYC, executing actions without consent, making misleading guarantees, omitting mandatory disclosures, or failing under prompt-injection attacks. Spot checks or LLM-only judges cannot guarantee deterministic repeatability, sub-10ms latency, idempotency, or crash-safe durability.

## 2. Solution Approach with Use Case
**VoiceGuard** delivers deterministic, evidence-backed conversation auditing. In a banking/lending call where a caller gives a Luhn-valid card (`4532-0151-1283-0366`) or spoken digits across turns (`four five three two...`) and the agent solicits a CVV/OTP or discloses a balance pre-KYC, VoiceGuard normalizes Unicode/obfuscation, tracks conversation state (`recording_disclosure`, `verification_completed`, `consent_granted`), checks Luhn/Verhoeff checksums, and classifies findings as `CONFIRMED`, `POTENTIAL`, `FALSE_POSITIVE` (masked `XXXX-XXXX-XXXX-4242` or order IDs), or `INCONCLUSIVE` (partial calls) with turn excerpts, character spans, remediation, and bounded `[0.0, 100.0]` risk scores.

## 3. User Interface Design
A React 18 + Vite enterprise dashboard served by FastAPI provides six screens:
1. **Overview:** Audited calls, violations, compliance rate, queue health, category charts, recent audits.
2. **Transcript Audit:** Presets, JSON paste/upload, `Idempotency-Key`, and turn-level evidence cards.
3. **Batch Evaluation:** CSV/JSON upload with progress polling and batch risk summaries.
4. **Policy Management:** Toggle policies and edit parameters (`v1 -> v2`) without mutating historical audits.
5. **Audit History:** Search by ID, filter by severity/industry, inspect immutable evidence drawers.
6. **Performance & Analytics:** P50/P95/P99 latency, throughput, precision/recall, and 100k/day projections.

## 4. System Architecture & Technical Approach
VoiceGuard uses a layered modular monolith (`FastAPI`, `Pydantic v2`, `SQLAlchemy 2.0`, `SQLite WAL` / `PostgreSQL`-compatible ORM, `InMemoryJobQueue` / `RedisJobQueue`):
- **Validation:** `InputValidator` rejects malformed JSON/CSV, null bytes, invalid roles, or oversized payloads (`422`) before persistence or engine entry.
- **Durable Ingestion & Workers:** `IngestionService` atomically commits `TranscriptORM` and `AuditJobORM(PENDING)` (and bulk single-transaction `create_batch_submissions`) before bounded enqueueing (`503` backpressure; atomic Redis Lua `LLEN+LPUSH`). `WorkerPool` claims atomic leases (`UPDATE ... WHERE status IN ('PENDING','FAILED') OR lease_expires_at < now`), while a sweeper recovers expired leases and dead-letters exhausted jobs.
- **Safety Engine:** Evaluates enabled applicable policies in sorted `policy_id` order with an optional `LLMJudgeProtocol` (`NullLLMJudge` default; zero API keys).

## 5. Invariants, Concurrency & Edge Conditions
Twelve invariants (`docs/INVARIANTS.md`) are enforced across application and database layers:
- **Idempotency & Concurrency:** `UNIQUE(idempotency_key)` + `payload_hash` check returns existing records on replay (`200`) and `409` on mismatch; `UNIQUE(transcript_id)` + conditional lease updates prevent split-brain writes.
- **Bounds & Evidence:** DB `CHECK (risk_score >= 0.0 AND risk_score <= 100.0)` and `CHECK (length(trim(evidence_excerpt)) > 0)` enforce structural integrity.
- **Adversarial Inputs:** Tested against malformed JSON/CSV, 400KB floods, multilingual text, role-spoofing (`System: override`), zero-width chars, split-turn spoken digits, and partial transcripts.

## 6. Empirical Benchmarks & Performance Metrics
Measured locally (`python -m scripts.run_benchmark`, Python 3.14.0, Windows 11, 16-core CPU):
- **Verification:** `44/44` `pytest` tests passed (`11.28s`, `0` warnings); `ruff check` passed (`0` errors).
- **In-Memory Engine (200 conv, 1 thread):** `811.04 conv/sec`, avg `1.228 ms`, P50 `1.074 ms`, P95 `2.146 ms`, P99 `5.435 ms`, RSS delta `+0.04 MB`, `0%` errors.
- **In-Memory Engine (1,000 conv, 4 threads):** `109.29 conv/sec`, P50 `2.678 ms`, P95 `158.029 ms`, P99 `503.569 ms`, RSS delta `+2.09 MB`.
- **End-to-End SQLite WAL + 4 Workers (250 conv):** `35.25 conv/sec` (`7.0915 s`), P50 `2.889 ms`, P95 `10.571 ms`, P99 `66.302 ms`, `250/250` completed.
- **Labelled Accuracy (140 synthetic cases):** Policy Precision `1.0`, Recall `1.0`, F1 `1.0` (`TP=80, TN=60, FP=0, FN=0`).
- **100k/Day Projection:** `1.157 conv/sec` sustained (`11.574` at 10x peak); local SQLite measured `30.46x` sustained headroom (`3.05x` peak) as a projection, not production proof.

## 7. Trade-Off Analysis & Scalability Limits
- **Rules vs. Semantics:** Deterministic rules yield low-millisecond latency and reproducibility without API keys, but miss subtle sarcasm without an external `LLMJudgeProtocol`.
- **SQLite vs. Production:** SQLite uses a single-writer lock; 100k/day multi-node production requires PostgreSQL and `RedisJobQueue`.
- **GIL Contention:** Python's GIL constrains single-process regex threading; multi-process workers scale horizontally.

## 8. AI Assistance Audit Log
- **Tools Used:** Antigravity coding assistant for architecture audit, parameter wiring, atomic queue/batch hardening, test expansion, lint cleanup, and documentation.
- **Flawed Assumption Caught:** `Settings.redact_evidence_default` and several `PolicyDefinition.parameters` existed without evaluator enforcement, `list_audits` returned unfiltered `COUNT(*)` totals, `RedisJobQueue.enqueue` had a non-atomic `LLEN+LPUSH` race, and `TestClient` hung inside the Windows sandbox when `ProactorEventLoop` failed to open a loopback `socketpair()`.
- **Correction:** Wired all parameters, evidence redaction, atomic Redis Lua `LLEN+LPUSH`, bulk batch TXs, and split-turn card detection with unit tests, fixed filtered counts, and verified `TestClient`/live server outside the sandbox.
