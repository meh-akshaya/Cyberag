"""Cross-encoder reranking, relevance thresholding, and context-budget selection."""

import asyncio
import math
from collections import Counter
from functools import lru_cache
from typing import Protocol

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.rag.retriever import RetrievedChunk

logger = get_logger(__name__)


class Reranker(Protocol):
    """Protocol for second-stage relevance scoring of candidate chunks."""

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        """Populate rerank_score on each chunk and return sorted descending."""


class CrossEncoderReranker:
    """Local CrossEncoder reranker (default: cross-encoder/ms-marco-MiniLM-L-6-v2)."""

    def __init__(self, model_name: str = "cross-encoder/ms-marco-MiniLM-L-6-v2") -> None:
        self.model_name = model_name
        self._model = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import CrossEncoder

            logger.info("Loading cross-encoder reranker %s", self.model_name)
            self._model = CrossEncoder(self.model_name)
        return self._model

    def _predict_sync(self, pairs: list[tuple[str, str]]) -> list[float]:
        model = self._get_model()
        raw_scores = model.predict(pairs, show_progress_bar=False)
        # Map raw logits to (0, 1) via sigmoid for uniform threshold comparison
        return [1.0 / (1.0 + math.exp(-float(s))) for s in raw_scores]

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        if not chunks:
            return []
        pairs = [(query, c.content) for c in chunks]
        scores = await asyncio.to_thread(self._predict_sync, pairs)
        for chunk, s in zip(chunks, scores, strict=True):
            chunk.rerank_score = s
        return sorted(chunks, key=lambda c: c.rerank_score or 0.0, reverse=True)


class HeuristicFallbackReranker:
    """Deterministic fallback reranker when cross-encoder is disabled."""

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        for c in chunks:
            vec_part = max(0.0, c.vector_score or 0.0)
            fts_part = min(1.0, (c.fts_score or 0.0))
            c.rerank_score = (
                round(0.75 * vec_part + 0.25 * fts_part, 4)
                if (vec_part or fts_part)
                else c.rrf_score
            )
        return sorted(chunks, key=lambda c: c.rerank_score or 0.0, reverse=True)


@lru_cache
def get_reranker() -> Reranker:
    settings = get_settings()
    if settings.RERANKER_ENABLED:
        return CrossEncoderReranker(model_name=settings.RERANKER_MODEL)
    return HeuristicFallbackReranker()


def select_context_chunks(
    ranked_chunks: list[RetrievedChunk],
    settings: Settings | None = None,
    max_chunks_per_doc: int = 3,
) -> list[RetrievedChunk]:
    """Apply relevance threshold, per-document diversity cap, and token budget."""
    cfg = settings or get_settings()
    selected: list[RetrievedChunk] = []
    doc_counts: Counter = Counter()
    used_tokens = 0

    for chunk in ranked_chunks:
        relevance = chunk.rerank_score if chunk.rerank_score is not None else chunk.rrf_score
        if relevance < cfg.MIN_RELEVANCE_SCORE:
            continue
        if doc_counts[chunk.document_id] >= max_chunks_per_doc:
            continue
        if used_tokens + chunk.token_count > cfg.MAX_CONTEXT_TOKENS and selected:
            continue

        selected.append(chunk)
        doc_counts[chunk.document_id] += 1
        used_tokens += chunk.token_count

        if len(selected) >= cfg.RETRIEVAL_TOP_N_FINAL:
            break

    return selected
