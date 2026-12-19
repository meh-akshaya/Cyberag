# CyberSec RAG (`Cyberag`)

**A security-first Retrieval-Augmented Generation (RAG) platform for cybersecurity engineering, engineered to resist cross-user data leakage, indirect prompt injection, RAG poisoning, and sensitive data exposure.**

CyberSec RAG is structured as a clean, auditable **modular monolith** built with FastAPI, PostgreSQL 16 + `pgvector`, Redis, local HuggingFace embeddings/cross-encoder reranking, Gemini / OpenAI-compatible LLM providers, and a dark-mode Next.js UI.

---

## Key Capabilities & Release Status

### Implemented & Verified (Release 1 + Security Validation Phase 1)
- **Authentication & Session Hardening:** Argon2id password hashing (`argon2-cffi`, `Type.ID`), constant-time login timing equalization, algorithm-pinned (`HS256`) JWTs with strict `iss`/`aud`/`type` validation, Redis JTI revocation on logout, and SHA-256-hashed **refresh token family rotation with reuse detection**.
- **Tenant-Isolated Document Intelligence Engine:** Supports `PDF` (PyMuPDF), `DOCX` (`python-docx`), `Markdown`, and `TXT` with bounded `64 KB` upload streaming, magic-byte validation, DOCX ZIP-bomb & compression-ratio guards, encrypted-PDF rejection, NFKC + invisible-character normalization, heading-aware/page-preserving chunking, and per-`(owner_id, collection_id)` SHA-256 deduplication.
- **SQL-Pre-Filtered Hybrid RAG Pipeline:** Combines `pgvector` HNSW cosine similarity (`BAAI/bge-small-en-v1.5`, 384 dims) and PostgreSQL `tsvector` GIN full-text search via Reciprocal Rank Fusion (RRF), followed by CPU `float64` cross-encoder reranking (`cross-encoder/ms-marco-MiniLM-L-6-v2`) with finite-score validation and an observable deterministic fallback (`HeuristicFallbackReranker`).
- **AI Security & DLP Layer:**
  - **Strict Private ACLs:** Owner and visibility ACLs execute **inside SQL `WHERE` clauses before ranking and `LIMIT`**, and administrators do not automatically gain read access to other users' private collections.
  - **Indirect Prompt Injection Detection & Multi-Chunk Quarantine:** Context-aware risk scoring across single chunks and adjacent chunk boundary windows with analytical-context dampening for educational OWASP/MITRE documents; high-risk uploads are automatically quarantined (`is_quarantined = true`) and excluded from all retrieval.
  - **Defense-in-Depth Context Framing & Citation Verification:** Escapes boundary tags and role prefixes inside `<untrusted_document_chunk>` envelopes, verifies `[C#]` citations against retrieved chunk IDs, and strips fabricated references.
  - **End-to-End DLP Redaction:** Scrubs synthetic/real API keys, JWTs, PEM private keys, credentialed database URIs, and secret assignments across ingested chunks, non-streaming/SSE-streaming responses (with multi-token holdback buffering), `RetrievalLog` telemetry, citations, and JSON logs/tracebacks.
- **Modern Cybersecurity UI:** Next.js 15 + Tailwind CSS + Lucide icons featuring Sign In / Register, Knowledge Base (drag-and-drop upload, trust tier badges, quarantine risk indicators, chunk inspector), AI Assistant (SSE streaming, Markdown/code rendering, verified `[C#]` citations, expandable Retrieved Context & Relevance panel), and Dashboard.

### Planned Roadmap (Releases 2 & 3)
- **Release 2:** Admin Security Center UI & quarantine inspection/approval endpoints, read-only allowlisted security tools (`lookup_cve`, `search_mitre_attack`, `explain_security_alert`) with taint gating.
- **Release 3:** Evaluation Lab UI & automated RAG/security benchmark runner (Recall@K, Precision@K, MRR, faithfulness, injection TPR/FPR), `HttpOnly` cookie session hardening, and GitHub Actions CI.

---

## Screenshots

### AI Assistant — Grounded Responses, Citations & End-to-End DLP Redaction
![CyberSec RAG AI Assistant showing verified C1 citation and DLP secret redaction](docs/images/ai-assistant.jpg)

### Knowledge Base — Trust Tiers, SHA-256 Deduplication & Automatic Quarantine
![CyberSec RAG Knowledge Base showing indexed documents and quarantined high-risk upload](docs/images/knowledge-base.jpg)

### Authentication — Argon2id & Rotating Refresh Token Sessions
![CyberSec RAG Sign In screen](docs/images/login.png)

---

## System Architecture

```text
+-----------------------------------------------------------------------------------+
|                        Next.js 15 Web Client (Tailwind + Lucide)                  |
|    [Auth]   [Knowledge Base]   [AI Assistant (SSE)]   [Dashboard]   [Settings]    |
+-----------------------------------------+-----------------------------------------+
                                          | REST + Server-Sent Events (/api/v1)
                                          v
+-----------------------------------------------------------------------------------+
|                         FastAPI Modular Monolith (Python 3.12)                    |
|  [Request ID & DLP JSON Logger] -> [Redis Rate Limiter] -> [JWT + Revocation Guard]|
+-----+------------------+--------------------+-------------------+-----------------+
      |                  |                    |                   |
      v                  v                    v                   v
+------------+   +----------------+   +---------------+   +-------------------+
| Ingestion  |   | Hybrid RAG     |   | AI Security   |   | Health & Audit    |
| - 64KB cap |   | - SQL ACLs     |   | - Injection   |   | - /health/ready   |
| - Magic    |   | - pgvector +   |   |   Scorer      |   | - SecurityEvents  |
|   bytes    |   |   FTS + RRF    |   | - Quarantine  |   | - AuditLogs       |
| - Chunker  |   | - CrossEncoder |   | - Stream DLP  |   | - RetrievalLogs   |
| - BGE-384  |   |   (float64)    |   | - Cite Check  |   |                   |
+-----+------+   +-------+--------+   +-------+-------+   +---------+---------+
      |                  |                    |                     |
      +------------------+--------------------+---------------------+
                         |
                         v
+-----------------------------------------------------------------------------------+
|                             Persistence & Model Layer                             |
|  +---------------------------------------+   +---------------------------------+  |
|  | PostgreSQL 16 + pgvector + GIN FTS    |   | Redis 7                         |  |
|  | - users, roles, refresh_tokens        |   | - Sliding-window rate limits    |  |
|  | - document_collections, documents     |   | - Revoked access-token JTIs     |  |
|  | - document_chunks, embeddings (HNSW)  |   +---------------------------------+  |
|  | - conversations, messages, logs       |   | LLM Providers (Env-configured)  |  |
|  +---------------------------------------+   | - Gemini (primary)              |  |
|  | Local Blob Storage (UUID keys)        |   | - OpenAI-compatible (alt)       |  |
|  +---------------------------------------+   +---------------------------------+  |
+-----------------------------------------------------------------------------------+
```

---

## RAG & Security Data Flow

### 1. Document Ingestion & Quarantine
```text
Upload (PDF/TXT/MD/DOCX)
  -> Bounded stream read (<= MAX_UPLOAD_SIZE_MB)
  -> Extension + magic-byte + DOCX ZIP-bomb/ratio check
  -> Per-(owner_id, collection_id) SHA-256 duplicate check (prevents existence oracle)
  -> Extraction (PyMuPDF / python-docx) + NFKC & invisible-char normalization
  -> Heading-aware & page-preserving chunking
  -> DLP secret redaction on chunks & headings
  -> Multi-signal injection scan (per-chunk + adjacent chunk boundary windows)
       |-- risk >= 0.75 --> status = "quarantined", is_quarantined = TRUE, SecurityEvent
       +-- risk <  0.75 --> BAAI/bge-small-en-v1.5 embeddings -> status = "indexed"
  (Every uploaded file retains trust_level = "untrusted_upload".)
```

### 2. Query Processing & Grounded Generation
```text
User Query
  -> JWT + Redis JTI check + Redis rate limit + conversation ownership check
  -> Prompt injection guard (blocks high-risk queries >= 0.85, flags >= 0.35)
  -> ACL-pre-filtered Hybrid Retrieval (WHERE owner/shared/curated AND indexed AND NOT quarantined)
       |-- Dense: pgvector cosine distance (<=>)
       +-- Sparse: PostgreSQL websearch_to_tsquery + ts_rank_cd
  -> Reciprocal Rank Fusion (RRF) + content hash deduplication
  -> CrossEncoder reranker (CPU float64, finite-checked, deterministic fallback if degraded)
  -> Relevance threshold (MIN_RELEVANCE_SCORE) & token budget selection
  -> Delimited context (<untrusted_document_chunk>, defense-in-depth only) -> LLM
  -> Streaming DLP holdback / output DLP scan + [C#] citation verification -> Client
```

---

## Security Threat Model Summary

| Threat | Primary Controls | Residual Risk & Documentation |
| :--- | :--- | :--- |
| **Cross-User Leakage & IDOR** | Server-side ownership checks on every route; ACL predicates inside SQL `WHERE` before `ORDER BY ... LIMIT`; per-scope SHA-256 dedup; admins excluded from other users' private collections. | Misconfigured `shared_read` / `curated_public` visibility. See [release1_architecture.md](docs/release1_architecture.md). |
| **Direct & Indirect Prompt Injection** | Multi-signal scoring + adjacent-chunk boundary window scanning; automatic quarantine; `<untrusted_document_chunk>` framing; citation ID verification; zero shell/execution tools. | Heuristic scoring & XML delimiters are defense-in-depth only; novel semantic phrasing may still influence LLM text generation. |
| **Credential / Secret Exposure (DLP)** | `redact_secrets()` across chunks, queries, LLM responses, SSE holdback buffer, citation snippets, `RetrievalLog`, and JSON logs/exceptions. | Custom unstructured secrets without recognizable prefixes/assignments may not match regex rules. |
| **Token & Auth Abuse** | Argon2id (`Type.ID`), constant-time unknown-user login check, `HS256` pinning (`iss`, `aud`, `type`), Redis JTI revocation, refresh-token family revocation on replay, proxy-header trust disabled by default. | Frontend stores JWTs in `sessionStorage` (recommended upgrade: `HttpOnly` cookies for internet production). |
| **Malicious / DoS File Uploads** | Bounded `64 KB` stream reads, magic-byte validation, DOCX entry/size/ratio caps, encrypted PDF rejection, extracted text char caps, UUID non-executable blob paths. | Parser-level native vulnerabilities in PDF/DOCX libraries remain mitigated via strict input caps and container isolation. |

Full empirical red-team results are documented in [docs/security_validation_phase1.md](docs/security_validation_phase1.md).

---

## Repository Structure

```text
cyberag/
├── backend/
│   ├── alembic/                  # PostgreSQL + pgvector migrations (0001_initial_schema.py)
│   ├── app/
│   │   ├── api/v1/               # auth, collections, documents, chat, health routers
│   │   ├── core/                 # config, logging, rate_limit, security_auth, exceptions
│   │   ├── db/                   # async SQLAlchemy engine & Base
│   │   ├── ingestion/            # validator, extractors, normalizer, chunker, pipeline
│   │   ├── models/               # ORM models (14 domain tables)
│   │   ├── rag/                  # embeddings, retriever, reranker, context_builder, llm_provider, pipeline
│   │   ├── repositories/         # ACL-enforcing DB repositories
│   │   ├── schemas/              # Pydantic v2 DTOs
│   │   ├── security/             # dlp.py, injection_detector.py
│   │   └── services/             # auth_service.py
│   ├── tests/
│   │   ├── unit/                 # Crypto, validation, chunker, reranker, DLP, injection unit tests
│   │   └── security/             # Live pgvector ACL, IDOR, Phase 1 red-team validation tests
│   ├── Dockerfile
│   └── pyproject.toml
├── frontend/
│   ├── src/
│   │   ├── app/                  # Next.js App Router entrypoint & dark styling
│   │   ├── components/           # AuthScreen, AppShell, KnowledgeView, AssistantView, DashboardView
│   │   └── lib/                  # API client (auto-refresh + SSE stream parser) & TypeScript types
│   ├── Dockerfile
│   ├── next.config.ts
│   └── package.json
├── docs/
│   ├── images/                   # UI screenshots embedded in README.md
│   ├── release1_architecture.md
│   └── security_validation_phase1.md
├── docker-compose.yml
└── .env.example
```

---

## Database Schema Overview

PostgreSQL 16 with `pgvector` manages 14 normalized application tables (created via `0001_initial_schema.py`):
- **Identity & Auth:** `roles`, `users`, `refresh_tokens` (SHA-256 token hashes + `family_id` rotation chain)
- **Knowledge & Vectors:** `document_collections`, `documents`, `document_chunks` (with persisted `tsvector` + GIN index), `embeddings` (`Vector(384)` + HNSW cosine index)
- **Conversations & Observability:** `conversations`, `messages`, `retrieval_logs`
- **Security & Evaluation (incl. R2/R3 schema):** `security_events`, `audit_logs`, `tool_execution_logs`, `evaluation_runs`, `evaluation_cases`

---

## API Endpoints (`/api/v1`)

| Method & Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health/live` | Public | Liveness probe |
| `GET /health/ready` | Public | Checks PostgreSQL, `pgvector`, Redis, embedding & reranker health |
| `POST /auth/register` | Public (rate-limited) | Register `analyst` account & default private collection |
| `POST /auth/login` | Public (rate-limited) | Verify Argon2id password & issue JWT pair |
| `POST /auth/refresh` | Refresh JWT | Rotate refresh token; revoke family on replay |
| `POST /auth/logout` | Bearer JWT | Revoke access JTI in Redis & refresh family in DB |
| `GET /auth/me` | Bearer JWT | Return current user profile & role |
| `GET /collections`, `POST /collections` | Bearer JWT | List accessible collections / create collection |
| `PATCH /collections/{id}`, `DELETE /collections/{id}` | Owner (or Admin on `curated_public`) | Update metadata or delete collection |
| `POST /documents/upload` | Bearer JWT (rate-limited) | Validate, extract, scan/quarantine, chunk & embed document |
| `GET /documents`, `GET /documents/{id}`, `GET /documents/{id}/chunks`, `DELETE /documents/{id}` | Owner / Shared / Owner-only delete | Inspect or delete documents and chunks |
| `GET /conversations`, `POST /conversations`, `GET /conversations/{id}`, `DELETE /conversations/{id}` | Owner only | Manage user-isolated chat sessions |
| `POST /conversations/{id}/messages?stream=true\|false` | Owner only (rate-limited) | Run RAG pipeline (JSON or SSE `retrieval`, `token`, `error`, `done`) |

---

## Getting Started

### Prerequisites
- Python 3.12+
- Node.js 22+ & npm
- Docker & Docker Compose (for `pgvector/pgvector:pg16` and `redis:7-alpine`)
- A `GEMINI_API_KEY` (or OpenAI-compatible credentials)

### 1. Configure Environment
```bash
cp .env.example backend/.env
# Edit backend/.env and set:
#   JWT_SECRET_KEY=<64-char random secret>
#   GEMINI_API_KEY=<your Gemini API key>
#   GEMINI_MODEL=gemini-3.5-flash-lite
```

### 2. Start PostgreSQL (`pgvector`) & Redis
```bash
docker compose up -d postgres redis
```

### 3. Run Migrations & Start the Backend
```bash
cd backend
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
*(First query/upload downloads `BAAI/bge-small-en-v1.5` and `cross-encoder/ms-marco-MiniLM-L-6-v2` to your local HuggingFace cache and runs both on CPU; `CrossEncoder` runs in `float64` on CPU for macOS ARM64 numerical stability.)*

### 4. Start the Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

### Alternative: Full Docker Compose Stack
```bash
cp .env.example .env
# Populate JWT_SECRET_KEY and GEMINI_API_KEY in .env
docker compose up --build
```

---

## Testing, Linting & Verification

All backend integration and security tests run against an isolated `cybersec_rag_test` database (never your development `cybersec_rag` database):

```bash
# Create isolated test database once
docker exec cybersec_rag_postgres psql -U cybersec -d cybersec_rag -c "CREATE DATABASE cybersec_rag_test;"

cd backend
.venv/bin/ruff check app tests
.venv/bin/mypy app
.venv/bin/pytest tests -v
```

Frontend typecheck & production build:
```bash
cd frontend
npx tsc --noEmit
npm run build
```

Verified baseline:
- `ruff check app tests` — `All checks passed!`
- `mypy app` — `Success: no issues found in 47 source files`
- `pytest tests -v` — `29 passed` (unit + `pgvector` ACL/IDOR + Phase 1 prompt injection & DLP tests)
- `next build` — compiled and bundled cleanly (`exit 0`)

---

## Known Limitations

- **Prompt Injection Defense-in-Depth:** Pattern scoring and `<untrusted_document_chunk>` XML delimiters cannot guarantee immunity against arbitrary paraphrased semantic prompt injections.
- **Citation Semantics:** `citation_verifier.py` verifies that cited `[C#]` IDs exist in the turn's retrieved set, not full semantic entailment.
- **Deployment Hardening Pending:** Before multi-tenant internet production, enable `HttpOnly` cookie token transport, add CSP headers, run dependency vulnerability audits (`pip-audit` / `npm audit`), and offload large-document ingestion to an async Redis worker.
