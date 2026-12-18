"""Shared pytest fixtures for unit, integration, and ACL isolation tests."""

import hashlib
import math
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.api.deps import get_rate_limiter, get_revocation_store
from app.api.v1.chat import _get_rag_llm_provider
from app.core.config import Settings
from app.core.rate_limit import RateLimiter
from app.core.security_auth import TokenRevocationStore
from app.db.base import Base
from app.db.session import get_db_session
from app.main import create_app
from app.rag.embeddings import EmbeddingProvider, get_embedding_provider
from app.rag.llm_provider import LLMProvider
from app.rag.reranker import HeuristicFallbackReranker, get_reranker


class DeterministicTestEmbeddingProvider:
    """Offline 384-dim deterministic embedder for fast, reproducible tests.

    Maps domain keywords into orthogonal basis directions + hash fallback so semantic
    cosine similarity reflects actual keyword/topic overlap without downloading models.
    """

    model_name = "test-deterministic-384"
    dimensions = 384

    _TOPIC_TERMS = [
        ("sql", 0),
        ("injection", 1),
        ("parameterized", 2),
        ("idor", 3),
        ("authorization", 4),
        ("jwt", 5),
        ("argon2id", 6),
        ("ransomware", 7),
        ("mitre", 8),
        ("secret", 9),
        ("confidential", 10),
        ("kerberos", 11),
        ("xss", 12),
        ("csrf", 13),
        ("tls", 14),
    ]

    def _embed_one(self, text_val: str) -> list[float]:
        vec = [0.0] * self.dimensions
        lower = text_val.lower()
        for term, idx in self._TOPIC_TERMS:
            if term in lower:
                vec[idx] += 5.0
        for token in lower.split():
            h = int(hashlib.sha256(token.encode("utf-8")).hexdigest(), 16)
            bucket = 16 + (h % (self.dimensions - 16))
            vec[bucket] += 1.0
        norm = math.sqrt(sum(x * x for x in vec)) or 1.0
        return [x / norm for x in vec]

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]

    async def embed_query(self, query: str) -> list[float]:
        return self._embed_one(query)


class StubTestLLMProvider:
    """Deterministic test LLM that cites retrieved chunks without external network calls."""

    model_name = "test-stub-llm"

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        if "TEST_FABRICATED_CITATION" in user_prompt:
            return "Documented finding [C1] and unsupported claim [C99]."
        if "TEST_SECRET_LEAK" in user_prompt:
            return "Summary [C1] leaked key: AIzaSyDummyLeakedGeminiKey123456789012345678."
        if "TEST_SECRET_LEAK" in user_prompt:
            return (
                "Summary [C1] leaked key: AIzaSyDummyLeakedGeminiKey123456789012345678."
            )
        return (
            "Based on the retrieved security documentation [C1], "
            "enforce strict server-side controls."
        )

    async def stream(self, system_prompt: str, user_prompt: str) -> AsyncIterator[str]:
        yield await self.generate(system_prompt, user_prompt)


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        APP_ENV="test",
        JWT_SECRET_KEY="test-jwt-secret-key-at-least-32-characters-long",
        DATABASE_URL=os.getenv(
            "TEST_DATABASE_URL",
            "postgresql+asyncpg://cybersec:cybersec_dev_pw@localhost:5432/cybersec_rag_test",
        ),
        UPLOAD_DIR=tmp_path / "uploads",
        RERANKER_ENABLED=False,
        MIN_RELEVANCE_SCORE=0.01,
    )


@pytest.fixture
async def db_session(test_settings: Settings) -> AsyncIterator[AsyncSession]:
    """Create isolated PostgreSQL+pgvector schema per test; skip cleanly if DB unreachable."""
    engine = create_async_engine(test_settings.DATABASE_URL, echo=False)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
    except Exception as exc:
        await engine.dispose()
        pytest.skip(f"PostgreSQL + pgvector test database unavailable: {exc}")

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
def test_embedder() -> EmbeddingProvider:
    return DeterministicTestEmbeddingProvider()


@pytest.fixture
async def api_client(
    db_session: AsyncSession, test_settings: Settings
) -> AsyncIterator[AsyncClient]:
    """FastAPI AsyncClient wired to isolated test DB, deterministic embedder, and stub LLM."""
    app = create_app()
    revocation_store = TokenRevocationStore(redis_client=None)
    rate_limiter = RateLimiter(redis_client=None)
    embedder: EmbeddingProvider = DeterministicTestEmbeddingProvider()
    reranker = HeuristicFallbackReranker()
    llm: LLMProvider = StubTestLLMProvider()

    async def _override_db() -> AsyncIterator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_db_session] = _override_db
    app.dependency_overrides[get_revocation_store] = lambda: revocation_store
    app.dependency_overrides[get_rate_limiter] = lambda: rate_limiter
    app.dependency_overrides[get_embedding_provider] = lambda: embedder
    app.dependency_overrides[get_reranker] = lambda: reranker
    app.dependency_overrides[_get_rag_llm_provider] = lambda: llm

    from app.core.config import get_settings

    app.dependency_overrides[get_settings] = lambda: test_settings

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
