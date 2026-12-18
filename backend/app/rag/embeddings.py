"""Embedding provider abstraction defaulting to BAAI/bge-small-en-v1.5 (384 dims)."""

import asyncio
from functools import lru_cache
from typing import Protocol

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


class SentenceTransformerEmbeddingProvider:
    """Local SentenceTransformers embedding provider with lazy thread-safe loading."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5", dimensions: int = 384) -> None:
        self.model_name = model_name
        self.dimensions = dimensions
        self._model = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            logger.info("Loading embedding model %s", self.model_name)
            self._model = SentenceTransformer(self.model_name)
            actual_dim = self._model.get_sentence_embedding_dimension()
            if actual_dim != self.dimensions:
                raise ValueError(
                    f"Model {self.model_name} produced {actual_dim} dims, "
                    f"expected {self.dimensions}."
                )
        return self._model

    def _encode_sync(self, texts: list[str]) -> list[list[float]]:
        model = self._get_model()
        vectors = model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        return [vec.tolist() for vec in vectors]

    async def embed_documents(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        return await asyncio.to_thread(self._encode_sync, texts)

    async def embed_query(self, query: str) -> list[float]:
        formatted = f"{_BGE_QUERY_PREFIX}{query}" if "bge" in self.model_name.lower() else query
        vectors = await asyncio.to_thread(self._encode_sync, [formatted])
        return vectors[0]


@lru_cache
def get_embedding_provider() -> EmbeddingProvider:
    """Return configured singleton EmbeddingProvider."""
    settings: Settings = get_settings()
    return SentenceTransformerEmbeddingProvider(
        model_name=settings.EMBEDDING_MODEL,
        dimensions=settings.EMBEDDING_DIMENSIONS,
    )
