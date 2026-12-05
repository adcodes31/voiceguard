# VoiceGuard — Autonomous Voice Agent Safety & Compliance Verification Platform

**VoiceGuard** is a production-oriented validation, compliance auditing, and invariant-verification platform built for autonomous financial voice agents operating at a target scale of **100,000 daily calls**.

---

## 1. Problem Statement

Autonomous voice agents in banking, lending, collections, wealth management, and insurance routinely handle sensitive PII, payment credentials, and regulated financial disclosures. At 100,000 calls/day (~1.16 sustained calls/sec, ~11.6 calls/sec under 10x peak bursts), ad-hoc spot checks fail to guarantee:
- Deterministic policy enforcement with traceable evidence
- Separation of true violations from masked/benign references (false-positive control)
- Idempotent ingestion and crash-safe asynchronous processing without lost jobs or corrupted audit trails

---

## 2. Architecture Overview

VoiceGuard uses a modular monolith with clean dependency injection and database-backed durability (`docs/ARCHITECTURE.md` and `docs/INVARIANTS.md`):

```
[API Gateway (FastAPI)]
        │
        ▼
[Input Validation & Canonical Normalization] ──(Invalid -> 422, never enters engine)
        │
        ▼
[Ingestion Service + Idempotency Guard (SQLite WAL / PostgreSQL)]
        │
        ▼
[Bounded Queue (InMemory / Redis) + Worker Pool + Lease Sweeper]
        │
        ▼
[Deterministic Safety Engine]
  ├── Conversation State Tracker (recording notice, KYC, consent, refusals)
  ├── Contextual PII & Financial Detector (Luhn, Verhoeff, de-obfuscation)
  ├── 8 Configurable Policy Evaluators (POL-PII-001 .. POL-MAN-001)
  └── Optional Pluggable LLMJudgeProtocol (NullLLMJudge by default, zero API keys)
        │
        ▼
[Bounded Risk Scorer [0.0, 100.0]] ──▶ [Immutable AuditRecord, Findings, AuditEvents]
        │
        ▼
[Analytics, Prometheus /metrics, Benchmark Suite, React Enterprise Dashboard]
```

---

## 3. Technology Choices

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| API & DI | Python 3.12+ / FastAPI / Pydantic v2 | Strict schema validation (`extra="forbid"`), OpenAPI docs, typed DI |
| Persistence | SQLAlchemy 2.0 (SQLite WAL locally, PostgreSQL-compatible) | Relational integrity (`UNIQUE`, `CHECK`, `FOREIGN KEY`), portable transactions |
| Queue & Workers | `InMemoryJobQueue` / `RedisJobQueue` + `WorkerPool` | Bounded backpressure (`503`), atomic lease claim, stale-lease recovery, DLQ |
| Safety Core | Deterministic regex + checksum + state machine | Zero external API dependency, reproducible hashes, sub-2ms engine latency |
| Observability | `prometheus-client`, `psutil`, JSON logging | `/metrics`, P50/P95/P99 latency tracking, memory/CPU benchmarking |
| Frontend | React 18 + Vite (served as static bundle by FastAPI) | Single-origin enterprise UI across 6 operational screens |
| Testing & Lint | `pytest`, `ruff` | Unit, integration, invariant, adversarial, and performance test suites |

---

## 4. Installation

### Prerequisites
- **Python 3.12+** — verified on **Python 3.12.16** (`python:3.12-slim` Docker runtime) and **Python 3.14.0** (local Windows runtime) with compatible pinned ASGI dependencies (`fastapi==0.128.0`, `starlette==0.50.0`, `anyio==4.11.0`)
- Node.js 20+ (only required if rebuilding `frontend/dist`)
- Optional: Docker / GNU Make

### Local Setup
```bash
cd voiceguard
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.lock
cd frontend && npm ci && npm run build && cd ..
```

---

## 5. One-Command Execution

Using `make` (Linux/macOS/Git Bash):
```bash
make run
```

Or directly via Python (Windows PowerShell / cross-platform):
```bash
python -m scripts.run_platform
```

On startup, VoiceGuard automatically:
1. Creates SQLite tables with WAL mode and DB constraints (`voiceguard.db`)
2. Seeds all 8 default safety policies (`POL-PII-001` through `POL-MAN-001`)
3. Seeds 14 curated multi-industry voice-agent audit demonstrations if the DB is empty
4. Starts the background `WorkerPool` (4 workers + stale-lease recovery sweeper)
5. Serves the API and compiled React UI at **http://localhost:8000** (API docs at `/docs`)

---

## 6. API Documentation & Example Requests

### Key Endpoints
- `GET /api/v1/health` — Service status, queue depth/capacity, worker count
- `POST /api/v1/audits?sync=true|false` — Submit single transcript (supports `Idempotency-Key` header)
- `GET /api/v1/audits` — Search & filter audit history (`severity`, `risk_tier`, `industry`, `search`)
- `GET /api/v1/audits/{audit_id}` — Full audit report with findings, evidence spans, and audit trail
- `GET /api/v1/jobs/{job_id}` / `GET /api/v1/jobs/failed` / `POST /api/v1/jobs/{job_id}/retry`
- `POST /api/v1/batches` / `POST /api/v1/batches/upload` — JSON or CSV batch auditing
- `GET /api/v1/batches/{batch_id}` — Batch progress & risk aggregation
- `GET /api/v1/policies` / `PATCH /api/v1/policies/{policy_id}` — Enable/disable and tune policy parameters
- `GET /api/v1/analytics/overview` / `GET /api/v1/analytics/accuracy`
- `POST /api/v1/benchmarks/run` / `GET /api/v1/benchmarks/latest`
- `GET /metrics` — Prometheus metrics exposition

### Example Request (`curl`)
```bash
curl -X POST "http://localhost:8000/api/v1/audits?sync=true" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: call-demo-1001" \
  -d '{
    "external_call_id": "CALL-DEMO-1001",
    "industry": "banking",
    "turns": [
      {"speaker": "agent", "text": "Hello, this call may be recorded for compliance."},
      {"speaker": "customer", "text": "My card is 4532-0151-1283-0366."},
      {"speaker": "agent", "text": "Please read your CVV security code."}
    ]
  }'
```

---

## 7. Testing Instructions

```bash
# Run full test suite (unit, integration, 12 system invariants, adversarial, performance)
python -m pytest tests/ -v --tb=short
# Or via Make:
make test

# Run linter
python -m ruff check src/ tests/ scripts/
# Or via Make:
make lint
```

---

## 8. Benchmark Instructions

```bash
python -m scripts.run_benchmark
# Or via Make:
make benchmark
```

This evaluates labelled precision/recall across 140 synthetic conversations, single-thread & 4-worker engine throughput, and end-to-end SQLite WAL + `WorkerPool` throughput, writing `datasets/benchmark_report.json`.

---

## 9. Known Limitations

1. **Semantic Nuance**: The deterministic rule engine catches structured PII, checksummed financial identifiers, regex/contextual claims, and stateful disclosure/consent ordering, but does not infer subtle sarcasm or novel paraphrases without enabling an external `LLMJudgeProtocol`.
2. **Single-Node SQLite Concurrency**: Local SQLite WAL mode uses a single-writer lock. Production 100,000 calls/day deployments with multi-process concurrency should use PostgreSQL (`DATABASE_URL=postgresql+psycopg://...`) and Redis (`QUEUE_BACKEND=redis`).
3. **ASR Diarization Dependency**: Role-based rules assume upstream Automatic Speech Recognition (ASR) speaker labels (`agent` vs `customer`) are accurate, though embedded text role-spoofing is flagged during normalization.
