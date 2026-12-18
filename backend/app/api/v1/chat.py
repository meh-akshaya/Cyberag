"""Conversational RAG assistant endpoints with owner isolation and SSE streaming."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_client_ip, get_current_user, get_rate_limiter
from app.core.config import Settings, get_settings
from app.core.rate_limit import RateLimiter
from app.db.session import get_db_session
from app.models.auth import User
from app.models.chat import Conversation, Message, RetrievalLog
from app.rag.embeddings import EmbeddingProvider, get_embedding_provider
from app.rag.llm_provider import LLMProvider, get_llm_provider
from app.rag.pipeline import RagPipeline
from app.rag.reranker import Reranker, get_reranker
from app.repositories.knowledge_repo import KnowledgeRepository
from app.schemas.chat import (
    ConversationCreate,
    ConversationDetailResponse,
    ConversationResponse,
    MessageCreate,
    MessageResponse,
)

router = APIRouter(prefix="/conversations", tags=["Assistant"])


def _get_rag_llm_provider(settings: Settings = Depends(get_settings)) -> LLMProvider:
    return get_llm_provider(settings)


@router.get("", response_model=list[ConversationResponse])
async def list_conversations(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConversationResponse]:
    stmt = (
        select(Conversation)
        .where(Conversation.user_id == user.id)
        .order_by(Conversation.updated_at.desc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [ConversationResponse.model_validate(c) for c in rows]


@router.post("", response_model=ConversationResponse, status_code=status.HTTP_201_CREATED)
async def create_conversation(
    payload: ConversationCreate,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ConversationResponse:
    if payload.collection_ids:
        await KnowledgeRepository(session).filter_authorized_collection_ids(
            payload.collection_ids, user
        )
    conv = Conversation(
        user_id=user.id,
        title=payload.title.strip(),
        collection_ids=payload.collection_ids,
    )
    session.add(conv)
    await session.commit()
    await session.refresh(conv)
    return ConversationResponse.model_validate(conv)


@router.get("/{conversation_id}", response_model=ConversationDetailResponse)
async def get_conversation(
    conversation_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    embedding_provider: EmbeddingProvider = Depends(get_embedding_provider),
    reranker: Reranker = Depends(get_reranker),
    llm_provider: LLMProvider = Depends(_get_rag_llm_provider),
    settings: Settings = Depends(get_settings),
) -> ConversationDetailResponse:
    pipeline = RagPipeline(session, embedding_provider, reranker, llm_provider, settings)
    conv = await pipeline.get_owned_conversation(conversation_id, user)
    msg_stmt = (
        select(Message).where(Message.conversation_id == conv.id).order_by(Message.created_at.asc())
    )
    msgs = (await session.execute(msg_stmt)).scalars().all()
    rlog_stmt = select(RetrievalLog.message_id, RetrievalLog.reranked_results_json).where(
        RetrievalLog.conversation_id == conv.id,
        RetrievalLog.message_id.is_not(None),
    )
    retrieved_by_msg = {row[0]: (row[1] or []) for row in (await session.execute(rlog_stmt)).all()}
    return ConversationDetailResponse(
        id=conv.id,
        user_id=conv.user_id,
        title=conv.title,
        collection_ids=conv.collection_ids,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        messages=[
            MessageResponse(
                id=m.id,
                conversation_id=m.conversation_id,
                role=m.role,
                content=m.content,
                citations=m.citations_json,
                retrieved_chunks=retrieved_by_msg.get(m.id, []),
                model_used=m.model_used,
                created_at=m.created_at,
            )
            for m in msgs
        ],
    )


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_conversation(
    conversation_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    embedding_provider: EmbeddingProvider = Depends(get_embedding_provider),
    reranker: Reranker = Depends(get_reranker),
    llm_provider: LLMProvider = Depends(_get_rag_llm_provider),
    settings: Settings = Depends(get_settings),
) -> None:
    pipeline = RagPipeline(session, embedding_provider, reranker, llm_provider, settings)
    conv = await pipeline.get_owned_conversation(conversation_id, user)
    await session.delete(conv)
    await session.commit()


@router.post("/{conversation_id}/messages")
async def send_message(
    conversation_id: uuid.UUID,
    payload: MessageCreate,
    request: Request,
    stream: bool = Query(default=False),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    embedding_provider: EmbeddingProvider = Depends(get_embedding_provider),
    reranker: Reranker = Depends(get_reranker),
    llm_provider: LLMProvider = Depends(_get_rag_llm_provider),
    rate_limiter: RateLimiter = Depends(get_rate_limiter),
    settings: Settings = Depends(get_settings),
):
    await rate_limiter.check(
        f"chat:msg:{user.id}:{get_client_ip(request)}", limit=60, window_seconds=300
    )
    pipeline = RagPipeline(session, embedding_provider, reranker, llm_provider, settings)

    if stream:
        return StreamingResponse(
            pipeline.stream_turn(
                user=user,
                conversation_id=conversation_id,
                query=payload.content,
                collection_ids=payload.collection_ids,
                category=payload.category,
            ),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    assistant_msg, retrieved_chunks = await pipeline.run_turn(
        user=user,
        conversation_id=conversation_id,
        query=payload.content,
        collection_ids=payload.collection_ids,
        category=payload.category,
    )
    return MessageResponse(
        id=assistant_msg.id,
        conversation_id=assistant_msg.conversation_id,
        role=assistant_msg.role,
        content=assistant_msg.content,
        citations=assistant_msg.citations_json,
        retrieved_chunks=retrieved_chunks,
        model_used=assistant_msg.model_used,
        created_at=assistant_msg.created_at,
    )
