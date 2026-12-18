# CyberSec RAG — Release 1 Architecture & Security Notes

This document accompanies the Release 1 implementation and explains the engineering and AppSec decisions behind each module.

---

## 1. Authentication & Refresh Token Rotation (`app/core/security_auth.py`)

### Password Storage: Argon2id
- Configured with `argon2-cffi` (`Type.ID`, `memory_cost=65536` KiB, `time_cost=3`, `parallelism=4`).
- **Why Argon2id?** Recommended by OWASP Password Storage Cheat Sheet to resist both GPU/ASIC parallel cracking (memory-hard) and side-channel timing attacks.
- On login, `needs_password_rehash` automatically upgrades legacy parameter hashes if costs are raised in future releases.

### JWT Access Tokens + Refresh Token Family Rotation
- **Access tokens** are short-lived (`15 min`), signed with explicit `HS256` algorithm pinning (`algorithms=[cfg.JWT_ALGORITHM]`) and `iss` validation to prevent `alg=none` and algorithm confusion attacks.
- **Refresh tokens** carry a `jti` and a `family_id`. Only the **SHA-256 hash** of a refresh token is stored in PostgreSQL (`refresh_tokens`), never the plaintext token.
- **Rotation & Reuse Detection:**
  1. When `/api/v1/auth/refresh` is called, the presented token's `jti` is checked in `refresh_tokens`.
  2. If the token is already marked `revoked_at` or `replaced_by_jti`, **token reuse is detected** (meaning either the legitimate user or an attacker replayed a rotated token). The server immediately revokes **every token in that `family_id`** and logs an audit/security event.
  3. Otherwise, the old token is marked rotated and a new refresh + access token pair is issued.
- **Logout:** Revokes the refresh family in PostgreSQL and places the current access token `jti` into Redis (`revoked_jti:<jti>`) until expiry.

---

## 2. Database-Level Retrieval Authorization (`pgvector` + FTS)

A frequent vulnerability in naive RAG systems is **post-retrieval filtering**: fetching `TOP_K` vectors from a global index and filtering by `user_id` afterward in Python. This causes two bugs:
1. If User B has high-similarity documents, they displace User A's documents in `TOP_K`, starving User A of results or leaking metadata via timing/counts.
2. Any bug in Python filtering exposes cross-tenant chunks.

### How CyberSec RAG Prevents Cross-User Leakage
- **Pre-filtered SQL queries:** Every vector similarity query (`embedding <=> :query_vec`) and keyword search (`websearch_to_tsquery`) joins `document_chunks -> documents -> document_collections` and enforces:
  ```sql
  WHERE d.status = 'indexed'
    AND c.is_quarantined = FALSE
    AND (
        d.owner_id = :caller_id
        OR col.visibility = 'curated_public'
        OR (col.visibility = 'shared_read' AND :is_authenticated)
    )
  ```
- Additionally, if `collection_ids` are passed in a query or conversation, the backend verifies the caller has access to each collection ID before executing retrieval.
- **SHA-256 Deduplication Scope:** Duplicate detection is scoped to `(owner_id, collection_id, sha256_hash)` rather than globally across all users, preventing a **file-existence oracle** attack where User B discovers whether User A uploaded a sensitive advisory.

---

## 3. Trust Boundaries in the RAG Pipeline

All uploaded documents (`PDF`, `TXT`, `Markdown`, `DOCX`) and retrieved chunks are treated as **untrusted data**, regardless of filename or claimed source (`NIST`, `OWASP`, etc.).

- **XML Delimiters (`<untrusted_document_chunk>`) and System Instructions are Defense-in-Depth Only:**
  - Prompt boundaries reduce accidental confusion between instructions and retrieved text, **but cannot deterministically stop prompt injection** inside the LLM's attention mechanism.
  - Real security comes from isolating privileges around the model: ACL-filtered retrieval, post-generation citation validation against actually retrieved chunk IDs, read-only tools (Release 2), and output DLP scanning (Release 2).

---

## 4. Embedding & LLM Provider Design

- **Embeddings:** `BAAI/bge-small-en-v1.5` (`384` dimensions) runs locally via `sentence-transformers` with L2 normalization (`normalize_embeddings=True`) so cosine distance (`<=>`) in `pgvector` matches dot-product similarity cleanly.
- **LLM Abstraction (`app/rag/llm_provider.py`):**
  - Primary: **Gemini API** (`google-genai`).
  - Alternative: **OpenAI-compatible REST API** (`httpx`).
  - If credentials are missing, the provider raises `LLMProviderUnavailableError` (`503`) explicitly rather than fabricating answers.
