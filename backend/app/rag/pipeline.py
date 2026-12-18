"""End-to-end RAG query pipeline: retrieval -> reranking -> delimited generation -> citations."""

import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import ResourceNotFoundError
from app.models.auth import User
from app.models.chat import Conversation, Message, RetrievalLog
from app.rag.citation_verifier import verify_and_extract_citations
from app.rag.context_builder import build_rag_prompt
from app.rag.embeddings import EmbeddingProvider
from app.rag.llm_provider import LLMProvider
from app.rag.reranker import Reranker, select_context_chunks
from app.rag.retriever import HybridRetriever, RetrievedChunk
from app.repositories.knowledge_repo import KnowledgeRepository

_INSUFFICIENT_EVIDENCE_MSG = (
    "I could not find sufficient supporting evidence in your authorized knowledge base "
    "to answer this question reliably. Upload relevant cybersecurity documents or select "
    "additional authorized collections and try again."
)


class RagPipeline:
    """Coordinates ACL-scoped hybrid retrieval, reranking, grounded generation, and telemetry."""

    def __init__(
        self,
        session: AsyncSession,
        embedding_provider: EmbeddingProvider,
        reranker: Reranker,
        llm_provider: LLMProvider,
        settings: Settings | None = None,
    ) -> None:
        self.session = session
        self.settings = settings or get_settings()
        self.retriever = HybridRetriever(session, embedding_provider, self.settings)
        self.reranker = reranker
        self.llm_provider = llm_provider
        self.knowledge_repo = KnowledgeRepository(session)

    async def get_owned_conversation(self, conversation_id: uuid.UUID, user: User) -> Conversation:
        stmt = select(Conversation).where(
            Conversation.id == conversation_id,
            Conversation.user_id == user.id,
        )
        conv = (await self.session.execute(stmt)).scalar_one_or_none()
        if conv is None:
            raise ResourceNotFoundError("Conversation not found.")
        return conv

    async def run_turn(
        self,
        user: User,
        conversation_id: uuid.UUID,
        query: str,
        collection_ids: list[uuid.UUID] | None = None,
        category: str | None = None,
    ) -> tuple[Message, list[dict[str, Any]]]:
        """Execute a complete non-streaming RAG turn."""
        conv = await self.get_owned_conversation(conversation_id, user)
        target_collections = collection_ids if collection_ids is not None else conv.collection_ids

        user_msg = Message(conversation_id=conv.id, role="user", content=query.strip())
        self.session.add(user_msg)
        await self.session.flush()

        selected, telemetry, start_ts = await self._retrieve_and_rerank(
            user=user,
            query=query,
            collection_ids=target_collections,
            category=category,
        )

        if not selected:
            assistant_msg = await self._persist_turn_result(
                conv=conv,
                user=user,
                query=query,
                target_collections=target_collections,
                category=category,
                selected=[],
                telemetry=telemetry,
                raw_answer=_INSUFFICIENT_EVIDENCE_MSG,
                citation_index={},
                model_used=None,
                start_ts=start_ts,
            )
            return assistant_msg, []

        history_turns = await self._load_recent_history(conv.id, exclude_msg_id=user_msg.id)
        prompt_ctx = build_rag_prompt(query, selected, history_turns=history_turns)
        raw_answer = await self.llm_provider.generate(
            system_prompt=prompt_ctx.system_prompt,
            user_prompt=prompt_ctx.user_prompt,
        )
        assistant_msg = await self._persist_turn_result(
            conv=conv,
            user=user,
            query=query,
            target_collections=target_collections,
            category=category,
            selected=selected,
            telemetry=telemetry,
            raw_answer=raw_answer,
            citation_index=prompt_ctx.citation_index,
            model_used=self.llm_provider.model_name,
            start_ts=start_ts,
        )
        return assistant_msg, self._serialize_retrieved(selected)

    async def stream_turn(
        self,
        user: User,
        conversation_id: uuid.UUID,
        query: str,
        collection_ids: list[uuid.UUID] | None = None,
        category: str | None = None,
    ) -> AsyncIterator[str]:
        """Execute a RAG turn yielding SSE-formatted events (`retrieval`, `token`, `done`)."""
        conv = await self.get_owned_conversation(conversation_id, user)
        target_collections = collection_ids if collection_ids is not None else conv.collection_ids

        user_msg = Message(conversation_id=conv.id, role="user", content=query.strip())
        self.session.add(user_msg)
        await self.session.flush()

        selected, telemetry, start_ts = await self._retrieve_and_rerank(
            user=user,
            query=query,
            collection_ids=target_collections,
            category=category,
        )
        retrieved_payload = self._serialize_retrieved(selected)
        yield _sse_event("retrieval", {"chunks": retrieved_payload, "telemetry": telemetry})

        if not selected:
            assistant_msg = await self._persist_turn_result(
                conv=conv,
                user=user,
                query=query,
                target_collections=target_collections,
                category=category,
                selected=[],
                telemetry=telemetry,
                raw_answer=_INSUFFICIENT_EVIDENCE_MSG,
                citation_index={},
                model_used=None,
                start_ts=start_ts,
            )
            yield _sse_event("token", {"delta": _INSUFFICIENT_EVIDENCE_MSG})
            yield _sse_event(
                "done",
                {
                    "message_id": str(assistant_msg.id),
                    "content": assistant_msg.content,
                    "citations": [],
                    "retrieved_chunks": [],
                    "model_used": None,
                },
            )
            return

        history_turns = await self._load_recent_history(conv.id, exclude_msg_id=user_msg.id)
        prompt_ctx = build_rag_prompt(query, selected, history_turns=history_turns)

        collected_chunks: list[str] = []
        async for delta in self.llm_provider.stream(
            system_prompt=prompt_ctx.system_prompt,
            user_prompt=prompt_ctx.user_prompt,
        ):
            collected_chunks.append(delta)
            yield _sse_event("token", {"delta": delta})

        raw_answer = "".join(collected_chunks)
        assistant_msg = await self._persist_turn_result(
            conv=conv,
            user=user,
            query=query,
            target_collections=target_collections,
            category=category,
            selected=selected,
            telemetry=telemetry,
            raw_answer=raw_answer,
            citation_index=prompt_ctx.citation_index,
            model_used=self.llm_provider.model_name,
            start_ts=start_ts,
        )
        yield _sse_event(
            "done",
            {
                "message_id": str(assistant_msg.id),
                "content": assistant_msg.content,
                "citations": assistant_msg.citations_json,
                "retrieved_chunks": retrieved_payload,
                "model_used": assistant_msg.model_used,
            },
        )

    async def _retrieve_and_rerank(
        self,
        user: User,
        query: str,
        collection_ids: list[uuid.UUID] | None,
        category: str | None,
    ) -> tuple[list[RetrievedChunk], dict[str, Any], float]:
        start_ts = time.perf_counter()
        fused, telemetry = await self.retriever.retrieve(
            user=user,
            query=query,
            collection_ids=collection_ids or None,
            category=category,
        )
        reranked = await self.reranker.score(query, fused)
        selected = select_context_chunks(reranked, settings=self.settings)
        return selected, telemetry, start_ts

    async def _load_recent_history(
        self, conversation_id: uuid.UUID, exclude_msg_id: uuid.UUID
    ) -> list[tuple[str, str]]:
        stmt = (
            select(Message)
            .where(Message.conversation_id == conversation_id, Message.id != exclude_msg_id)
            .order_by(Message.created_at.desc())
            .limit(6)
        )
        rows = list((await self.session.execute(stmt)).scalars().all())
        rows.reverse()
        return [(m.role, m.content) for m in rows]

    async def _persist_turn_result(
        self,
        conv: Conversation,
        user: User,
        query: str,
        target_collections: list[uuid.UUID] | None,
        category: str | None,
        selected: list[RetrievedChunk],
        telemetry: dict[str, Any],
        raw_answer: str,
        citation_index: dict[str, RetrievedChunk],
        model_used: str | None,
        start_ts: float,
    ) -> Message:
        verified = verify_and_extract_citations(raw_answer, citation_index)
        assistant_msg = Message(
            conversation_id=conv.id,
            role="assistant",
            content=verified.cleaned_text,
            citations_json=verified.citations,
            retrieved_chunk_ids=[c.chunk_id for c in selected],
            security_metadata_json={
                "stripped_invalid_refs": verified.stripped_invalid_refs,
                "untrusted_context_delimited": True,
            },
            model_used=model_used,
        )
        self.session.add(assistant_msg)
        await self.session.flush()

        latency_ms = int((time.perf_counter() - start_ts) * 1000)
        self.session.add(
            RetrievalLog(
                user_id=user.id,
                conversation_id=conv.id,
                message_id=assistant_msg.id,
                query_text=query.strip(),
                filters_json={
                    "collection_ids": [str(cid) for cid in (target_collections or [])],
                    "category": category,
                },
                vector_candidates=telemetry["vector_candidates"],
                fts_candidates=telemetry["fts_candidates"],
                fused_results_json=[
                    {"chunk_id": str(c.chunk_id), "rrf_score": round(c.rrf_score, 5)}
                    for c in selected
                ],
                reranked_results_json=self._serialize_retrieved(selected),
                latency_ms=latency_ms,
            )
        )
        await self.session.commit()
        return assistant_msg

    @staticmethod
    def _serialize_retrieved(chunks: list[RetrievedChunk]) -> list[dict[str, Any]]:
        return [
            {
                "ref": f"C{idx}",
                "chunk_id": str(c.chunk_id),
                "document_id": str(c.document_id),
                "filename": c.filename,
                "page_number": c.page_number,
                "section_heading": c.section_heading,
                "trust_level": c.trust_level,
                "relevance_score": round(
                    c.rerank_score if c.rerank_score is not None else c.rrf_score, 4
                ),
                "content": c.content,
            }
            for idx, c in enumerate(chunks, start=1)
        ]


def _sse_event(event_name: str, data: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data)}\n\n"
