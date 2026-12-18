"""ACL-pre-filtered hybrid retrieval (pgvector cosine + PostgreSQL FTS) with RRF fusion."""

import hashlib
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.models.auth import User
from app.models.knowledge import Document, DocumentChunk, DocumentCollection, Embedding
from app.rag.embeddings import EmbeddingProvider
from app.repositories.knowledge_repo import KnowledgeRepository


@dataclass
class RetrievedChunk:
    """Retrieved chunk with provenance, retrieval scores, and trust metadata."""

    chunk_id: uuid.UUID
    document_id: uuid.UUID
    collection_id: uuid.UUID
    filename: str
    category: str
    trust_level: str
    source_origin: str
    page_number: int | None
    section_heading: str | None
    content: str
    token_count: int
    vector_score: float | None = None
    fts_score: float | None = None
    rrf_score: float = 0.0
    rerank_score: float | None = None


class HybridRetriever:
    """Executes ACL-scoped dense vector search and sparse FTS, fused via RRF.

    SECURITY INVARIANT:
    Authorization predicates (owner_id / collection visibility / indexed / non-quarantined)
    are enforced INSIDE the SQL WHERE clause before top-k ranking, never post-filtered.
    """

    def __init__(
        self,
        session: AsyncSession,
        embedding_provider: EmbeddingProvider,
        settings: Settings | None = None,
    ) -> None:
        self.session = session
        self.embedding_provider = embedding_provider
        self.settings = settings or get_settings()
        self.knowledge_repo = KnowledgeRepository(session)

    async def retrieve(
        self,
        user: User,
        query: str,
        collection_ids: list[uuid.UUID] | None = None,
        category: str | None = None,
        top_k_vector: int | None = None,
        top_k_fts: int | None = None,
    ) -> tuple[list[RetrievedChunk], dict[str, Any]]:
        """Run authorized hybrid retrieval and return (fused_chunks, telemetry_dict)."""
        allowed_collection_ids: list[uuid.UUID] | None = None
        if collection_ids:
            allowed_collection_ids = await self.knowledge_repo.filter_authorized_collection_ids(
                collection_ids, user
            )

        k_vec = top_k_vector or self.settings.RETRIEVAL_TOP_K_VECTOR
        k_fts = top_k_fts or self.settings.RETRIEVAL_TOP_K_FTS
        query_vec = await self.embedding_provider.embed_query(query)

        vec_rows = await self._vector_search(
            user=user,
            query_vector=query_vec,
            collection_ids=allowed_collection_ids,
            category=category,
            limit=k_vec,
        )
        fts_rows = await self._fts_search(
            user=user,
            query_text=query,
            collection_ids=allowed_collection_ids,
            category=category,
            limit=k_fts,
        )

        fused = self._reciprocal_rank_fusion(vec_rows, fts_rows)
        telemetry = {
            "vector_candidates": len(vec_rows),
            "fts_candidates": len(fts_rows),
            "fused_count": len(fused),
        }
        return fused, telemetry

    @staticmethod
    def _acl_predicates(
        user: User,
        collection_ids: list[uuid.UUID] | None,
        category: str | None,
    ) -> list[Any]:
        # Enforce strict owner/visibility isolation even for admin assistant queries so
        # private documents owned by other users never leak into cross-user RAG context.
        predicates: list[Any] = [
            Document.status == "indexed",
            DocumentChunk.is_quarantined.is_(False),
            or_(
                DocumentCollection.owner_id == user.id,
                DocumentCollection.visibility.in_(("shared_read", "curated_public")),
            ),
        ]
        if collection_ids:
            predicates.append(DocumentChunk.collection_id.in_(collection_ids))
        if category:
            predicates.append(Document.category == category)
        return predicates

    async def _vector_search(
        self,
        user: User,
        query_vector: list[float],
        collection_ids: list[uuid.UUID] | None,
        category: str | None,
        limit: int,
    ) -> list[RetrievedChunk]:
        distance_expr = Embedding.embedding.cosine_distance(query_vector)
        similarity_expr = (1.0 - distance_expr).label("similarity")

        stmt = (
            select(
                DocumentChunk.id.label("chunk_id"),
                DocumentChunk.document_id,
                DocumentChunk.collection_id,
                Document.filename,
                Document.category,
                Document.trust_level,
                Document.source_origin,
                DocumentChunk.page_number,
                DocumentChunk.section_heading,
                DocumentChunk.content,
                DocumentChunk.token_count,
                similarity_expr,
            )
            .join(Embedding, Embedding.chunk_id == DocumentChunk.id)
            .join(Document, Document.id == DocumentChunk.document_id)
            .join(DocumentCollection, DocumentCollection.id == DocumentChunk.collection_id)
            .where(*self._acl_predicates(user, collection_ids, category))
            .order_by(distance_expr.asc())
            .limit(limit)
        )
        rows = (await self.session.execute(stmt)).mappings().all()
        return [
            RetrievedChunk(
                chunk_id=r["chunk_id"],
                document_id=r["document_id"],
                collection_id=r["collection_id"],
                filename=r["filename"],
                category=r["category"],
                trust_level=r["trust_level"],
                source_origin=r["source_origin"],
                page_number=r["page_number"],
                section_heading=r["section_heading"],
                content=r["content"],
                token_count=r["token_count"],
                vector_score=float(r["similarity"]),
            )
            for r in rows
        ]

    async def _fts_search(
        self,
        user: User,
        query_text: str,
        collection_ids: list[uuid.UUID] | None,
        category: str | None,
        limit: int,
    ) -> list[RetrievedChunk]:
        if not query_text.strip():
            return []

        ts_query = func.websearch_to_tsquery("english", query_text)
        fts_rank_expr = func.ts_rank_cd(DocumentChunk.search_vector, ts_query).label("fts_rank")

        stmt = (
            select(
                DocumentChunk.id.label("chunk_id"),
                DocumentChunk.document_id,
                DocumentChunk.collection_id,
                Document.filename,
                Document.category,
                Document.trust_level,
                Document.source_origin,
                DocumentChunk.page_number,
                DocumentChunk.section_heading,
                DocumentChunk.content,
                DocumentChunk.token_count,
                fts_rank_expr,
            )
            .join(Document, Document.id == DocumentChunk.document_id)
            .join(DocumentCollection, DocumentCollection.id == DocumentChunk.collection_id)
            .where(
                *self._acl_predicates(user, collection_ids, category),
                DocumentChunk.search_vector.op("@@")(ts_query),
            )
            .order_by(fts_rank_expr.desc())
            .limit(limit)
        )
        rows = (await self.session.execute(stmt)).mappings().all()
        return [
            RetrievedChunk(
                chunk_id=r["chunk_id"],
                document_id=r["document_id"],
                collection_id=r["collection_id"],
                filename=r["filename"],
                category=r["category"],
                trust_level=r["trust_level"],
                source_origin=r["source_origin"],
                page_number=r["page_number"],
                section_heading=r["section_heading"],
                content=r["content"],
                token_count=r["token_count"],
                fts_score=float(r["fts_rank"]),
            )
            for r in rows
        ]

    @staticmethod
    def _reciprocal_rank_fusion(
        vec_rows: list[RetrievedChunk],
        fts_rows: list[RetrievedChunk],
        rrf_k: int = 60,
    ) -> list[RetrievedChunk]:
        """Merge dense and sparse result lists via RRF and deduplicate identical text."""
        by_id: dict[uuid.UUID, RetrievedChunk] = {}

        for rank, item in enumerate(vec_rows, start=1):
            entry = by_id.setdefault(item.chunk_id, item)
            entry.vector_score = item.vector_score
            entry.rrf_score += 1.0 / (rrf_k + rank)

        for rank, item in enumerate(fts_rows, start=1):
            existing = by_id.get(item.chunk_id)
            if existing is None:
                by_id[item.chunk_id] = item
                target = item
            else:
                existing.fts_score = item.fts_score
                target = existing
            target.rrf_score += 1.0 / (rrf_k + rank)

        sorted_chunks = sorted(by_id.values(), key=lambda c: c.rrf_score, reverse=True)

        deduped: list[RetrievedChunk] = []
        seen_hashes: set[str] = set()
        for chunk in sorted_chunks:
            digest = hashlib.sha256(chunk.content.strip().lower().encode("utf-8")).hexdigest()
            if digest not in seen_hashes:
                seen_hashes.add(digest)
                deduped.append(chunk)
        return deduped
