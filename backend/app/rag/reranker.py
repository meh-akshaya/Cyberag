"""Cross-encoder reranking with float64 stability, finiteness checks, and safe fallback."""

import asyncio
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Any, Protocol

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.rag.retriever import RetrievedChunk

logger = get_logger(__name__)

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


@dataclass
class RerankerHealth:
    """Observable health snapshot for the active reranker."""

    status: str  # "uninitialized" | "ok" | "degraded_fallback" | "disabled"
    model_name: str
    dtype: str
    fallback_count: int = 0
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Reranker(Protocol):
    """Protocol for second-stage relevance scoring of candidate chunks."""

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        """Populate finite rerank_score on each chunk and return sorted descending."""

    def get_health(self) -> dict[str, Any]:
        """Return non-blocking health status without triggering model downloads."""


def _stable_sigmoid(logit: float) -> float:
    """Compute numerically stable sigmoid in [0.0, 1.0] for a finite logit."""
    if not math.isfinite(logit):
        raise ValueError(f"Non-finite logit passed to sigmoid: {logit!r}")
    if logit >= 0:
        return 1.0 / (1.0 + math.exp(-logit))
    exp_val = math.exp(logit)
    return exp_val / (1.0 + exp_val)


def _safe_finite(value: float | None, default: float = 0.0) -> float:
    if value is None:
        return default
    f = float(value)
    return f if math.isfinite(f) else default


class HeuristicFallbackReranker:
    """Deterministic, finite fallback reranker preserving ACL-filtered candidates.

    Combines bounded dense vector similarity, normalized FTS rank, and exact query-term
    overlap into a finite [0.0, 1.0] relevance score without lowering MIN_RELEVANCE_SCORE.
    """

    def __init__(self, reason: str = "cross_encoder_disabled") -> None:
        self._reason = reason

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        if not chunks:
            return []
        query_terms = set(_TOKEN_RE.findall(query.lower()))

        for chunk in chunks:
            vec_part = min(1.0, max(0.0, _safe_finite(chunk.vector_score, 0.0)))
            fts_raw = max(0.0, _safe_finite(chunk.fts_score, 0.0))
            fts_part = fts_raw / (1.0 + fts_raw) if fts_raw > 0 else 0.0

            lexical_overlap = 0.0
            if query_terms:
                chunk_terms = set(_TOKEN_RE.findall(chunk.content.lower()))
                lexical_overlap = len(query_terms & chunk_terms) / len(query_terms)

            if vec_part > 0.0 and fts_part > 0.0:
                combined = 0.60 * vec_part + 0.25 * fts_part + 0.15 * lexical_overlap
            elif vec_part > 0.0:
                combined = 0.80 * vec_part + 0.20 * lexical_overlap
            elif fts_part > 0.0:
                combined = 0.60 * fts_part + 0.40 * lexical_overlap
            else:
                rrf_part = min(1.0, max(0.0, _safe_finite(chunk.rrf_score, 0.0) * 20.0))
                combined = 0.50 * rrf_part + 0.50 * lexical_overlap

            score = round(min(1.0, max(0.0, combined)), 6)
            if not math.isfinite(score):
                score = 0.0
            chunk.rerank_score = score

        return sorted(chunks, key=lambda c: c.rerank_score or 0.0, reverse=True)

    def get_health(self) -> dict[str, Any]:
        return RerankerHealth(
            status="disabled",
            model_name="heuristic_fallback",
            dtype="float64",
            fallback_count=0,
            last_error=self._reason if self._reason != "cross_encoder_disabled" else None,
        ).to_dict()


class CrossEncoderReranker:
    """Local CPU CrossEncoder reranker with float64 precision and observable fallback.

    Casting the underlying BERT sequence classifier to float64 (`model.double()`) on CPU
    avoids the Apple Accelerate (`libBLAS.dylib` $NEWLAPACK) float32 SGEMM/SGEMV bug on
    macOS ARM64 that produces NaNs on padded batches and SIGBUS on single-pair inference.
    """

    def __init__(
        self,
        model_name: str = "cross-encoder/ms-marco-MiniLM-L-6-v2",
        use_float64: bool = True,
    ) -> None:
        self.model_name = model_name
        self.use_float64 = use_float64
        self._model = None
        self._fallback = HeuristicFallbackReranker(reason="cross_encoder_fallback")
        self._health = RerankerHealth(
            status="uninitialized",
            model_name=model_name,
            dtype="float64" if use_float64 else "float32",
        )

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import CrossEncoder

            logger.info(
                "Loading cross-encoder reranker %s on CPU (float64=%s)",
                self.model_name,
                self.use_float64,
            )
            ce = CrossEncoder(self.model_name, device="cpu")
            if self.use_float64 and hasattr(ce, "model") and ce.model is not None:
                ce.model = ce.model.double()
            self._model = ce
            self._health.status = "ok"
            self._health.last_error = None
        return self._model

    def _predict_sync(self, pairs: list[tuple[str, str]]) -> list[float]:
        model = self._get_model()
        raw_scores = model.predict(pairs, show_progress_bar=False)
        if len(raw_scores) != len(pairs):
            raise ValueError(
                f"CrossEncoder returned {len(raw_scores)} scores for {len(pairs)} pairs."
            )

        probabilities: list[float] = []
        for idx, raw_score in enumerate(raw_scores):
            score = float(raw_score)
            if not math.isfinite(score):
                raise ValueError(
                    f"Non-finite CrossEncoder logit {score!r} at candidate index {idx}."
                )
            prob = _stable_sigmoid(score)
            if not math.isfinite(prob):
                raise ValueError(f"Non-finite probability {prob!r} at candidate index {idx}.")
            probabilities.append(round(prob, 6))
        return probabilities

    async def score(self, query: str, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
        if not chunks:
            return []
        pairs = [(query, c.content) for c in chunks]
        try:
            scores = await asyncio.to_thread(self._predict_sync, pairs)
            for chunk, s in zip(chunks, scores, strict=True):
                chunk.rerank_score = s
            self._health.status = "ok"
            self._health.last_error = None
            return sorted(chunks, key=lambda c: c.rerank_score or 0.0, reverse=True)
        except Exception as exc:
            self._health.status = "degraded_fallback"
            self._health.fallback_count += 1
            self._health.last_error = f"{type(exc).__name__}: {exc}"
            logger.error(
                "CrossEncoder reranker failed; falling back to deterministic heuristic scorer",
                extra={
                    "extra_fields": {
                        "model_name": self.model_name,
                        "candidate_count": len(chunks),
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                        "fallback_count": self._health.fallback_count,
                    }
                },
            )
            return await self._fallback.score(query, chunks)

    def get_health(self) -> dict[str, Any]:
        return self._health.to_dict()


@lru_cache
def get_reranker() -> Reranker:
    settings = get_settings()
    if settings.RERANKER_ENABLED:
        return CrossEncoderReranker(model_name=settings.RERANKER_MODEL, use_float64=True)
    return HeuristicFallbackReranker()


def select_context_chunks(
    ranked_chunks: list[RetrievedChunk],
    settings: Settings | None = None,
    max_chunks_per_doc: int = 3,
) -> list[RetrievedChunk]:
    """Apply finite relevance threshold, per-document diversity cap, and token budget."""
    cfg = settings or get_settings()
    selected: list[RetrievedChunk] = []
    doc_counts: Counter = Counter()
    used_tokens = 0

    for chunk in ranked_chunks:
        relevance = chunk.rerank_score if chunk.rerank_score is not None else chunk.rrf_score
        if not math.isfinite(float(relevance)):
            logger.warning(
                "Dropping chunk with non-finite relevance score",
                extra={"extra_fields": {"chunk_id": str(chunk.chunk_id)}},
            )
            continue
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
