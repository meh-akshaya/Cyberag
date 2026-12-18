"""Embedding provider abstraction defaulting to BAAI/bge-small-en-v1.5 (384 dims)."""

import asyncio
import math
from functools import lru_cache
from typing import Any, Protocol

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_BGE_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


class EmbeddingProvider(Protocol):
    """Protocol for dense text embedding backends."""

    model_name: str
    dimensions: int

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed document chunks."""

    async def embed_query(self, query: str) -> list[float]:
        """Embed a retrieval query."""


def _validate_vectors(vectors: list[list[float]], expected_dim: int) -> list[list[float]]:
    """Ensure every embedding has exact dimensions and finite float values."""
    validated: list[list[float]] = []
    for vec in vectors:
        if len(vec) != expected_dim:
            raise ValueError(
                f"Embedding dimension mismatch: got {len(vec)}, expected {expected_dim}."
            )
        clean = [float(x) for x in vec]
        if not all(math.isfinite(x) for x in clean):
            raise ValueError("Embedding model produced non-finite (NaN/Inf) coordinates.")
        validated.append(clean)
    return validated


class SentenceTransformerEmbeddingProvider:
    """Local SentenceTransformers embedding provider with lazy loading and finiteness checks."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5", dimensions: int = 384) -> None:
        self.model_name = model_name
        self.dimensions = dimensions
        self._model = None
        self._status = "uninitialized"
        self._last_error: str | None = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            logger.info("Loading embedding model %s", self.model_name)
            try:
                model = SentenceTransformer(self.model_name, device="cpu")
                actual_dim = model.get_sentence_embedding_dimension()
                if actual_dim != self.dimensions:
                    raise ValueError(
                        f"Model {self.model_name} produced {actual_dim} dims, "
                        f"expected {self.dimensions}."
                    )
                self._model = model
                self._status = "ok"
                self._last_error = None
            except Exception as exc:
                self._status = "error"
                self._last_error = f"{type(exc).__name__}: {exc}"
                raise
        return self._model

    def _encode_sync(self, texts: list[str]) -> list[list[float]]:
        model = self._get_model()
        vectors = model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        return _validate_vectors([vec.tolist() for vec in vectors], self.dimensions)

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        return await asyncio.to_thread(self._encode_sync, texts)

    async def embed_query(self, query: str) -> list[float]:
        formatted = f"{_BGE_QUERY_PREFIX}{query}" if "bge" in self.model_name.lower() else query
        vectors = await asyncio.to_thread(self._encode_sync, [formatted])
        return vectors[0]

    def get_health(self) -> dict[str, Any]:
        return {
            "status": self._status,
            "model_name": self.model_name,
            "dimensions": self.dimensions,
            "last_error": self._last_error,
        }


@lru_cache
def get_embedding_provider() -> EmbeddingProvider:
    """Return configured singleton EmbeddingProvider."""
    settings: Settings = get_settings()
    return SentenceTransformerEmbeddingProvider(
        model_name=settings.EMBEDDING_MODEL,
        dimensions=settings.EMBEDDING_DIMENSIONS,
    )
